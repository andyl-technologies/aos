//! OCI container registry, publication, and garbage-collection Connect RPC routes.

use std::sync::Arc;

use axum::body::Bytes;

use crate::service::RpcService;

use super::super::transport::{rpc_dispatch, rpc_known, RpcFuture};

macro_rules! routes {
    ($macro:ident $(, $arg:expr)*) => {
        $macro!($($arg,)* {
            ("PackageService", "ListPackages") => list_packages,
            ("PackageService", "GetPackage") => get_package,
            ("DocumentationService", "GetPackageDocumentation") => get_package_documentation,
            ("DocumentationService", "GetPackageAbilityReference") => get_package_ability_reference,
            ("DocumentationService", "GetReleaseAbilityGraph") => get_release_ability_graph,
            ("DocumentationService", "SearchPackageDocumentation") => search_package_documentation,
            ("DocumentationService", "ListPackageOptions") => list_package_options,
            ("DocumentationService", "GetPackageOption") => get_package_option,
            ("DocumentationService", "ComparePackageDocumentation") => compare_package_documentation,
            ("DocumentationService", "GetDocumentationArtifact") => get_documentation_artifact,
            ("DocumentationService", "GetPackageDocumentationSchema") => get_package_documentation_schema,
            ("ChannelService", "ListChannels") => list_channels,
            ("ChannelService", "GetChannel") => get_channel,
            ("ImageService", "ListImages") => list_images,
            ("ImageService", "GetImage") => get_image,
            ("ImageService", "ResolveImage") => resolve_image,
            ("ContainerService", "ListContainerRepositories") => list_container_repositories,
            ("ContainerService", "GetContainerRepository") => get_container_repository,
            ("ContainerService", "PlanCreateContainerRepository") => plan_create_container_repository,
            ("ContainerService", "CreateContainerRepository") => create_container_repository,
            ("ContainerService", "PlanUpdateContainerRepository") => plan_update_container_repository,
            ("ContainerService", "UpdateContainerRepository") => update_container_repository,
            ("ContainerService", "PlanDeleteContainerRepository") => plan_delete_container_repository,
            ("ContainerService", "DeleteContainerRepository") => delete_container_repository,
            ("ContainerService", "ListContainerTags") => list_container_tags,
            ("ContainerService", "GetContainerTag") => get_container_tag,
            ("ContainerService", "ResolveContainerTag") => resolve_container_tag,
            ("ContainerService", "ListContainerTagHistory") => list_container_tag_history,
            ("ContainerService", "PlanSetContainerTag") => plan_set_container_tag,
            ("ContainerService", "SetContainerTag") => set_container_tag,
            ("ContainerService", "PlanUnsetContainerTag") => plan_unset_container_tag,
            ("ContainerService", "UnsetContainerTag") => unset_container_tag,
            ("ContainerService", "GetContainerManifest") => get_container_manifest,
            ("ContainerService", "ListContainerPlatforms") => list_container_platforms,
            ("ContainerService", "GetContainerPlatform") => get_container_platform,
            ("ContainerService", "ListContainerLayers") => list_container_layers,
            ("ContainerService", "GetContainerLayer") => get_container_layer,
            ("ContainerService", "ListContainerReferrers") => list_container_referrers,
            ("ContainerService", "ListContainerPublications") => list_container_publications,
            ("ContainerService", "GetContainerProvenance") => get_container_provenance,
            ("ContainerService", "GetContainerRetentionPolicy") => get_container_retention_policy,
            ("ContainerService", "PlanSetContainerRetentionPolicy") => plan_set_container_retention_policy,
            ("ContainerService", "SetContainerRetentionPolicy") => set_container_retention_policy,
            ("ContainerService", "GetContainerNamespace") => get_container_namespace,
            ("ContainerService", "PlanSetContainerNamespace") => plan_set_container_namespace,
            ("ContainerService", "SetContainerNamespace") => set_container_namespace,
            ("ContainerService", "PlanRunContainerGc") => plan_run_container_gc,
            ("ContainerService", "RunContainerGc") => run_container_gc,
            ("ContainerService", "CancelContainerGcRun") => cancel_container_gc_run,
            ("ContainerService", "GetContainerGcRun") => get_container_gc_run,
            ("ContainerService", "ListContainerGcRuns") => list_container_gc_runs,
            ("ContainerService", "ListContainerGcCandidates") => list_container_gc_candidates,
            ("ContainerService", "ListContainerGcBlockers") => list_container_gc_blockers,
            ("ContainerService", "ListContainerGcPlacementActions") => list_container_gc_placement_actions,
            ("ContainerService", "RequeueContainerGcPlacementAction") => requeue_container_gc_placement_action,
            ("ContainerService", "ListContainerUntrackedInventory") => list_container_untracked_inventory,
            ("ContainerService", "PlanRepairContainerUntrackedObject") => plan_repair_container_untracked_object,
            ("ContainerService", "RepairContainerUntrackedObject") => repair_container_untracked_object,
            ("ContainerService", "GetContainerUntrackedRepair") => get_container_untracked_repair,
            ("ContainerService", "PlanContainerRegistryPurgeFence") => plan_container_registry_purge_fence,
            ("ContainerService", "ApplyContainerRegistryPurgeFence") => apply_container_registry_purge_fence,
            ("ContainerService", "GetContainerRegistryPurgeFence") => get_container_registry_purge_fence,
            ("ContainerService", "BeginContainerPublication") => begin_container_publication,
            ("ContainerService", "GetContainerPublication") => get_container_publication,
            ("ContainerService", "CommitContainerPublication") => commit_container_publication,
            ("ContainerService", "AbortContainerPublication") => abort_container_publication,
        })
    };
}

pub(super) fn is_known(service: &str, method: &str) -> bool {
    routes!(rpc_known, service, method)
}

pub(super) fn dispatch(
    service: &str,
    method: &str,
    svc: Arc<RpcService>,
    auth: Option<String>,
    body: Bytes,
) -> Option<RpcFuture> {
    routes!(rpc_dispatch, service, method, svc, auth, body)
}
