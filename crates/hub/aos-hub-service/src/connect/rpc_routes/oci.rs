//! Package, documentation, channel, image, and OCI container Connect RPC routes.

use axum::Router;

use super::super::transport::{rpc_route, SharedState};

/// Mounts package, documentation, channel, image, and container RPC handlers onto `r`.
pub(super) fn mount(mut r: Router<SharedState>) -> Router<SharedState> {
    // PackageService
    r = rpc_route!(r, "/aos.hub.v1.PackageService/ListPackages", list_packages);
    r = rpc_route!(r, "/aos.hub.v1.PackageService/GetPackage", get_package);
    // DocumentationService
    r = rpc_route!(
        r,
        "/aos.hub.v1.DocumentationService/GetPackageDocumentation",
        get_package_documentation
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DocumentationService/GetPackageAbilityReference",
        get_package_ability_reference
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DocumentationService/GetReleaseAbilityGraph",
        get_release_ability_graph
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DocumentationService/SearchPackageDocumentation",
        search_package_documentation
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DocumentationService/ListPackageOptions",
        list_package_options
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DocumentationService/GetPackageOption",
        get_package_option
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DocumentationService/ComparePackageDocumentation",
        compare_package_documentation
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DocumentationService/GetDocumentationArtifact",
        get_documentation_artifact
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DocumentationService/GetPackageDocumentationSchema",
        get_package_documentation_schema
    );
    // ChannelService
    r = rpc_route!(r, "/aos.hub.v1.ChannelService/ListChannels", list_channels);
    r = rpc_route!(r, "/aos.hub.v1.ChannelService/GetChannel", get_channel);
    // ImageService — signed catalog discovery and immutable disk resolution.
    r = rpc_route!(r, "/aos.hub.v1.ImageService/ListImages", list_images);
    r = rpc_route!(r, "/aos.hub.v1.ImageService/GetImage", get_image);
    r = rpc_route!(r, "/aos.hub.v1.ImageService/ResolveImage", resolve_image);
    // ContainerService - OCI administration and verified publication.
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/ListContainerRepositories",
        list_container_repositories
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/GetContainerRepository",
        get_container_repository
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/PlanCreateContainerRepository",
        plan_create_container_repository
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/CreateContainerRepository",
        create_container_repository
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/PlanUpdateContainerRepository",
        plan_update_container_repository
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/UpdateContainerRepository",
        update_container_repository
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/PlanDeleteContainerRepository",
        plan_delete_container_repository
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/DeleteContainerRepository",
        delete_container_repository
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/ListContainerTags",
        list_container_tags
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/GetContainerTag",
        get_container_tag
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/ResolveContainerTag",
        resolve_container_tag
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/ListContainerTagHistory",
        list_container_tag_history
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/PlanSetContainerTag",
        plan_set_container_tag
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/SetContainerTag",
        set_container_tag
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/PlanUnsetContainerTag",
        plan_unset_container_tag
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/UnsetContainerTag",
        unset_container_tag
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/GetContainerManifest",
        get_container_manifest
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/ListContainerPlatforms",
        list_container_platforms
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/GetContainerPlatform",
        get_container_platform
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/ListContainerLayers",
        list_container_layers
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/GetContainerLayer",
        get_container_layer
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/ListContainerReferrers",
        list_container_referrers
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/ListContainerPublications",
        list_container_publications
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/GetContainerProvenance",
        get_container_provenance
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/GetContainerRetentionPolicy",
        get_container_retention_policy
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/PlanSetContainerRetentionPolicy",
        plan_set_container_retention_policy
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/SetContainerRetentionPolicy",
        set_container_retention_policy
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/GetContainerNamespace",
        get_container_namespace
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/PlanSetContainerNamespace",
        plan_set_container_namespace
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/SetContainerNamespace",
        set_container_namespace
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/PlanRunContainerGc",
        plan_run_container_gc
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/RunContainerGc",
        run_container_gc
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/CancelContainerGcRun",
        cancel_container_gc_run
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/GetContainerGcRun",
        get_container_gc_run
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/ListContainerGcRuns",
        list_container_gc_runs
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/ListContainerGcCandidates",
        list_container_gc_candidates
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/ListContainerGcBlockers",
        list_container_gc_blockers
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/ListContainerGcPlacementActions",
        list_container_gc_placement_actions
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/RequeueContainerGcPlacementAction",
        requeue_container_gc_placement_action
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/ListContainerUntrackedInventory",
        list_container_untracked_inventory
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/PlanRepairContainerUntrackedObject",
        plan_repair_container_untracked_object
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/RepairContainerUntrackedObject",
        repair_container_untracked_object
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/GetContainerUntrackedRepair",
        get_container_untracked_repair
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/PlanContainerRegistryPurgeFence",
        plan_container_registry_purge_fence
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/ApplyContainerRegistryPurgeFence",
        apply_container_registry_purge_fence
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/GetContainerRegistryPurgeFence",
        get_container_registry_purge_fence
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/BeginContainerPublication",
        begin_container_publication
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/GetContainerPublication",
        get_container_publication
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/CommitContainerPublication",
        commit_container_publication
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/AbortContainerPublication",
        abort_container_publication
    );
    r
}
