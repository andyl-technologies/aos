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
        #[arg(long)]
        idempotency_key: String,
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
        #[arg(long)]
        idempotency_key: String,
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
mod tests {
    use clap::Parser as _;

    use super::*;
    use crate::cli::{Cli, Commands, HubCmd, HubRegistryCmd};

    #[test]
    fn parses_repository_inventory_and_platform_inspection() {
        let cli = Cli::try_parse_from([
            "aos",
            "hub",
            "registry",
            "container",
            "repository",
            "list",
            "andyl/main",
            "--repository-prefix",
            "base/",
            "--page-size",
            "25",
        ])
        .expect("container repository list command");
        let Commands::Hub { command } = cli.command else {
            panic!("expected Hub container repository list command");
        };
        let HubCmd::Registry { command } = *command else {
            panic!("expected Hub container repository list command");
        };
        let HubRegistryCmd::Container { command } = *command else {
            panic!("expected Hub container repository list command");
        };
        let HubContainerCmd::Repository {
                                    command:
                                        HubContainerRepositoryCmd::List {
                                            registry,
                                            repository_prefix,
                                            pagination,
                                            ..
                                        },
                                } = *command else {
            panic!("expected Hub container repository list command");
        };
        assert_eq!(registry, "andyl/main");
        assert_eq!(repository_prefix.as_deref(), Some("base/"));
        assert_eq!(pagination.page_size, Some(25));

        Cli::try_parse_from([
            "aos",
            "hub",
            "registry",
            "container",
            "platform",
            "show",
            "andyl/main",
            "aos",
            "stable",
            "linux/amd64",
            "--os-version",
            "6.8",
            "--os-feature",
            "seccomp",
            "--os-feature",
            "landlock",
        ])
        .expect("container platform show command");

        Cli::try_parse_from([
            "aos",
            "hub",
            "registry",
            "container",
            "layer",
            "show",
            "andyl/main",
            "aos",
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
        ])
        .expect("container layer show binds root, manifest, and layer digests");

        assert!(
            Cli::try_parse_from([
                "aos",
                "hub",
                "registry",
                "container",
                "provenance",
                "show",
                "andyl/main",
                "aos",
                "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            ])
            .is_err()
        );
        Cli::try_parse_from([
            "aos",
            "hub",
            "registry",
            "container",
            "provenance",
            "show",
            "andyl/main",
            "aos",
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "--release",
            "1.2.3",
        ])
        .expect("container provenance binds the exact release identity");
    }

    #[test]
    fn reviewed_mutations_expose_sealed_plan_and_apply_subcommands() {
        Cli::try_parse_from([
            "aos",
            "hub",
            "registry",
            "container",
            "tag",
            "set",
            "plan",
            "andyl/main",
            "aos",
            "stable",
            "--digest",
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "--if-version",
            "7",
            "--idempotency-key",
            "tag-set-plan-1",
        ])
        .expect("manual tag plan command");

        assert!(
            Cli::try_parse_from([
                "aos",
                "hub",
                "registry",
                "container",
                "tag",
                "unset",
                "plan",
                "andyl/main",
                "aos",
                "manual",
                "--if-version",
                "7",
                "--idempotency-key",
                "tag-unset-plan-1",
            ])
            .is_err()
        );
        Cli::try_parse_from([
            "aos",
            "hub",
            "registry",
            "container",
            "tag",
            "unset",
            "plan",
            "andyl/main",
            "aos",
            "manual",
            "--if-version",
            "7",
            "--if-digest",
            "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
            "--idempotency-key",
            "tag-unset-plan-1",
        ])
        .expect("manual tag unset binds the exact prior digest");

        Cli::try_parse_from([
            "aos",
            "hub",
            "registry",
            "container",
            "retention",
            "set",
            "apply",
            "--plan-id",
            "plan-1",
            "--confirm-hash",
            "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "--idempotency-key",
            "retention-apply-1",
            "--yes",
        ])
        .expect("retention apply command");

        assert!(
            Cli::try_parse_from([
                "aos",
                "hub",
                "registry",
                "container",
                "retention",
                "set",
                "apply",
                "--plan-id",
                "plan-1",
                "--confirm-hash",
                "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                "--idempotency-key",
                "retention-apply-1",
                "--untagged-grace",
                "7d",
            ])
            .is_err(),
            "apply must reject planning flags"
        );
    }

    #[test]
    fn container_gc_exposes_exact_plan_apply_cancel_get_and_bounded_lists() {
        assert!(
            Cli::try_parse_from([
                "aos",
                "hub",
                "registry",
                "container",
                "gc",
                "plan",
                "andyl/main",
            ])
            .is_err()
        );
        Cli::try_parse_from([
            "aos",
            "hub",
            "registry",
            "container",
            "gc",
            "plan",
            "andyl/main",
            "--if-version",
            "7",
            "--idempotency-key",
            "gc-plan-1",
        ])
        .expect("GC plan requires the retention policy CAS version and idempotency key");
        let retiring = Cli::try_parse_from([
            "aos",
            "hub",
            "registry",
            "container",
            "gc",
            "plan",
            "andyl/main",
            "--if-version",
            "7",
            "--idempotency-key",
            "gc-retire-plan-1",
            "--retire-registry",
        ])
        .expect("GC plan accepts catalog retirement");
        let Commands::Hub { command } = retiring.command else {
            panic!("expected Hub container GC plan command");
        };
        let HubCmd::Registry { command } = *command else {
            panic!("expected Hub container GC plan command");
        };
        let HubRegistryCmd::Container { command } = *command else {
            panic!("expected Hub container GC plan command");
        };
        let HubContainerCmd::Gc {
                                    command:
                                        HubContainerGcCmd::Plan {
                                            retire_registry, ..
                                        },
                                } = *command else {
            panic!("expected Hub container GC plan command");
        };
        assert!(retire_registry);
        Cli::try_parse_from([
            "aos",
            "hub",
            "registry",
            "container",
            "gc",
            "apply",
            "--plan-id",
            "gc-1",
            "--confirm-hash",
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "--idempotency-key",
            "change-1",
            "--yes",
        ])
        .expect("GC apply carries confirmation and idempotency");
        Cli::try_parse_from([
            "aos",
            "hub",
            "registry",
            "container",
            "gc",
            "requeue",
            "andyl/main",
            "gc-1",
            "action-1",
            "--if-version",
            "9",
            "--idempotency-key",
            "repair-1",
            "--yes",
        ])
        .expect("GC requeue binds registry, run, action, CAS, and idempotency");
        assert!(
            Cli::try_parse_from([
                "aos",
                "hub",
                "registry",
                "container",
                "gc",
                "cancel",
                "andyl/main",
                "gc-1",
                "--idempotency-key",
                "cancel-1",
            ])
            .is_err(),
            "GC cancel requires the reviewed run CAS version"
        );
        let cancel = Cli::try_parse_from([
            "aos",
            "hub",
            "registry",
            "container",
            "gc",
            "cancel",
            "andyl/main",
            "gc-1",
            "--if-version",
            "1",
            "--idempotency-key",
            "cancel-1",
        ])
        .expect("GC cancel binds registry, run, CAS, and idempotency");
        let Commands::Hub { command } = cancel.command else {
            panic!("expected Hub container GC cancel command");
        };
        let HubCmd::Registry { command } = *command else {
            panic!("expected Hub container GC cancel command");
        };
        let HubRegistryCmd::Container { command } = *command else {
            panic!("expected Hub container GC cancel command");
        };
        let HubContainerCmd::Gc {
                                    command:
                                        HubContainerGcCmd::Cancel {
                                            registry,
                                            run_id,
                                            if_version,
                                            idempotency_key,
                                            ..
                                        },
                                } = *command else {
            panic!("expected Hub container GC cancel command");
        };
        assert_eq!(
            (
                registry.as_str(),
                run_id.as_str(),
                if_version.as_str(),
                idempotency_key.as_str()
            ),
            ("andyl/main", "gc-1", "1", "cancel-1")
        );
        Cli::try_parse_from([
            "aos",
            "hub",
            "registry",
            "container",
            "gc",
            "get",
            "andyl/main",
            "gc-1",
        ])
        .expect("GC get command");
        Cli::try_parse_from([
            "aos",
            "hub",
            "registry",
            "container",
            "gc",
            "list",
            "andyl/main",
            "--resource",
            "placement-actions",
            "--run-id",
            "gc-1",
            "--state",
            "failed",
            "--page-size",
            "25",
        ])
        .expect("GC placement-action keyset list");

        Cli::try_parse_from([
            "aos",
            "hub",
            "registry",
            "container",
            "gc",
            "untracked",
            "list",
            "andyl/main",
            "--page-size",
            "25",
            "--page-token",
            "opaque-current-head-cursor",
        ])
        .expect("untracked inventory uses bounded keyset pagination");
        Cli::try_parse_from([
            "aos",
            "hub",
            "registry",
            "container",
            "gc",
            "untracked",
            "repair",
            "plan",
            "andyl/main",
            "--placement-id",
            "4",
            "--inventory-generation-id",
            "inventory-7",
            "--object-key",
            "oci/blobs/sha256/deadbeef",
            "--if-version",
            "12",
            "--idempotency-key",
            "repair-plan-1",
        ])
        .expect("untracked repair plan binds head, object, placement, and epoch");
        Cli::try_parse_from([
            "aos",
            "hub",
            "registry",
            "container",
            "gc",
            "untracked",
            "repair",
            "apply",
            "--plan-id",
            "repair-1",
            "--confirm-hash",
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "--if-version",
            "1",
            "--idempotency-key",
            "repair-apply-1",
            "--yes",
        ])
        .expect("untracked repair apply binds plan, confirmation, CAS, and retry key");
        Cli::try_parse_from([
            "aos",
            "hub",
            "registry",
            "container",
            "gc",
            "untracked",
            "repair-status",
            "repair-1",
        ])
        .expect("untracked repair status is actor-bound by plan identity");
        Cli::try_parse_from([
            "aos",
            "hub",
            "registry",
            "container",
            "gc",
            "purge-fence",
            "plan",
            "andyl/main",
            "--action",
            "begin",
            "--if-version",
            "9",
            "--idempotency-key",
            "purge-plan-key",
        ])
        .expect("purge-fence begin plan binds the registry CAS");
        Cli::try_parse_from([
            "aos",
            "hub",
            "registry",
            "container",
            "gc",
            "purge-fence",
            "apply",
            "--plan-id",
            "purge-plan-1",
            "--confirm-hash",
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "--if-version",
            "1",
            "--idempotency-key",
            "purge-apply-1",
            "--yes",
        ])
        .expect("purge-fence apply binds review, CAS, and retry identity");
        Cli::try_parse_from([
            "aos",
            "hub",
            "registry",
            "container",
            "gc",
            "purge-fence",
            "status",
            "purge-plan-1",
        ])
        .expect("purge-fence status is actor-bound by plan identity");
    }
}
