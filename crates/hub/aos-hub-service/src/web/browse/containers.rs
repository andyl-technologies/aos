//! Container repositories, tags, and manifests.

use axum::http::HeaderMap;

use aos_hub_model::clock::Instant;

use super::access::{browse_rate_limited, load_visible, session_indicator};
use super::{BrowseQuery, Rendered};
use crate::service::RpcService;
use crate::web::console_render::urlencode;
use crate::web::container_browse_pages;
use crate::web::release_browse::ReleaseContext;

/// Lists the immutable container roots belonging to the selected release.
pub async fn containers(
    svc: &RpcService,
    headers: &HeaderMap,
    slug: &str,
    query: &BrowseQuery,
) -> Rendered {
    if let Some(limited) = browse_rate_limited(svc, headers).await {
        return limited;
    }
    let started = Instant::now();
    let Some((registry, status)) = load_visible(svc, headers, slug).await else {
        return Rendered::NotFound;
    };
    if !svc.container_rollout.pull {
        return Rendered::PageUnavailable("Container browsing is not enabled for this Hub.");
    }
    let context =
        match ReleaseContext::load(&svc.db, registry.id, query.release.as_deref(), true).await {
            Ok(context) => context,
            Err(response) => return response,
        };
    if let Some(redirect) = query.pin_release(&format!("/{slug}/-/containers"), &context) {
        return redirect;
    }
    let (containers, authority, session) = futures_util::future::join3(
        svc.db.list_release_browse_containers(registry.id),
        svc.container_distribution_authority(registry.id),
        session_indicator(svc, headers),
    )
    .await;
    let Ok(containers) = containers else {
        return Rendered::ServiceUnavailable;
    };
    Rendered::Html(container_browse_pages::release_index(
        &registry,
        status.as_ref(),
        &context,
        &containers,
        authority.ok().flatten().as_deref(),
        query,
        started,
        &session,
    ))
}

/// Lists OCI repositories visible through one registry.
///
/// Anonymous callers can open this page only for public registries. Internal
/// and private registries retain the same session-aware non-disclosure policy
/// as every other browse page.
pub async fn container_repositories(
    svc: &RpcService,
    headers: &HeaderMap,
    slug: &str,
    query: &BrowseQuery,
) -> Rendered {
    if let Some(limited) = browse_rate_limited(svc, headers).await {
        return limited;
    }
    let started = Instant::now();
    let Some((registry, status)) = load_visible(svc, headers, slug).await else {
        return Rendered::NotFound;
    };
    if !svc.container_rollout.pull {
        return Rendered::PageUnavailable("Container browsing is not enabled for this Hub.");
    }
    let filter = aos_hub_db::db::OciRepositoryListFilter {
        repository_prefix: query.query().map(str::to_string),
        lifecycle_state: Some("active".to_string()),
    };
    let Ok(page) = svc
        .db
        .list_oci_admin_repositories(
            registry.id,
            &filter,
            aos_hub_db::db::OCI_ADMIN_MAX_PAGE_SIZE,
            query.cursor.as_deref(),
        )
        .await
    else {
        return Rendered::NotFound;
    };
    let authority = svc
        .container_distribution_authority(registry.id)
        .await
        .ok()
        .flatten();
    let session = session_indicator(svc, headers).await;
    Rendered::Html(container_browse_pages::repository_index(
        &registry,
        status.as_ref(),
        &page.items,
        authority.as_deref(),
        query.query(),
        page.next_cursor.as_deref(),
        started,
        &session,
    ))
}

/// Shows one OCI repository and its current public tag pointers.
pub async fn container_repository(
    svc: &RpcService,
    headers: &HeaderMap,
    slug: &str,
    query: &BrowseQuery,
) -> Rendered {
    if let Some(limited) = browse_rate_limited(svc, headers).await {
        return limited;
    }
    let Some(repository_name) = query.repository.as_deref() else {
        return Rendered::NotFound;
    };
    let Ok(repository_name) = aos_oci_types::RepositoryName::parse(repository_name) else {
        return Rendered::NotFound;
    };
    let started = Instant::now();
    let Some((registry, status)) = load_visible(svc, headers, slug).await else {
        return Rendered::NotFound;
    };
    if !svc.container_rollout.pull {
        return Rendered::PageUnavailable("Container browsing is not enabled for this Hub.");
    }
    let Ok(Some(repository)) = svc
        .db
        .oci_admin_repository(registry.id, &repository_name)
        .await
    else {
        return Rendered::NotFound;
    };
    if let Some(release) = query.release.as_deref() {
        let context = match ReleaseContext::load(&svc.db, registry.id, Some(release), false).await {
            Ok(context) => context,
            Err(response) => return response,
        };
        let Ok(containers) = svc.db.list_release_browse_containers(registry.id).await else {
            return Rendered::ServiceUnavailable;
        };
        let containers = containers
            .into_iter()
            .filter(|container| {
                container.repository == repository_name
                    && Some(container.release.as_str()) == context.selected()
            })
            .collect::<Vec<_>>();
        if containers.len() == 1 {
            let container = &containers[0];
            return Rendered::TemporaryRedirect(format!(
                "/{slug}/-/containers/manifest?repository={}&digest={}&release={}",
                urlencode(repository_name.as_str()),
                urlencode(&container.digest.to_string()),
                urlencode(&container.release)
            ));
        }
        let authority = svc
            .container_distribution_authority(registry.id)
            .await
            .ok()
            .flatten();
        return Rendered::Html(container_browse_pages::release_index(
            &registry,
            status.as_ref(),
            &context,
            &containers,
            authority.as_deref(),
            query,
            started,
            &session_indicator(svc, headers).await,
        ));
    }
    let Ok(page) = svc
        .db
        .list_oci_admin_tags(
            registry.id,
            &repository_name,
            &aos_hub_db::db::OciTagListFilter::default(),
            aos_hub_db::db::OCI_ADMIN_MAX_PAGE_SIZE,
            query.cursor.as_deref(),
        )
        .await
    else {
        return Rendered::NotFound;
    };
    let authority = svc
        .container_distribution_authority(registry.id)
        .await
        .ok()
        .flatten();
    let session = session_indicator(svc, headers).await;
    Rendered::Html(container_browse_pages::repository(
        &registry,
        status.as_ref(),
        &repository,
        &page.items,
        authority.as_deref(),
        page.next_cursor.as_deref(),
        started,
        &session,
    ))
}

/// Shows one current OCI tag, its immutable target, and runnable platforms.
pub async fn container_tag(
    svc: &RpcService,
    headers: &HeaderMap,
    slug: &str,
    query: &BrowseQuery,
) -> Rendered {
    if let Some(limited) = browse_rate_limited(svc, headers).await {
        return limited;
    }
    let (Some(repository), Some(tag)) = (query.repository.as_deref(), query.tag.as_deref()) else {
        return Rendered::NotFound;
    };
    let (Ok(repository), Ok(tag)) = (
        aos_oci_types::RepositoryName::parse(repository),
        aos_oci_types::Tag::parse(tag),
    ) else {
        return Rendered::NotFound;
    };
    let started = Instant::now();
    let Some((registry, status)) = load_visible(svc, headers, slug).await else {
        return Rendered::NotFound;
    };
    if !svc.container_rollout.pull {
        return Rendered::PageUnavailable("Container browsing is not enabled for this Hub.");
    }
    let Ok(Some(tag_record)) = svc
        .db
        .resolve_oci_admin_tag(registry.id, &repository, &tag)
        .await
    else {
        return Rendered::NotFound;
    };
    let reference = aos_oci_types::ManifestReference::Digest(tag_record.digest);
    let Ok(Some(manifest)) = svc
        .db
        .oci_admin_manifest(registry.id, &repository, &reference)
        .await
    else {
        return Rendered::NotFound;
    };
    let Ok(page) = svc
        .db
        .list_oci_admin_platforms(
            registry.id,
            &repository,
            tag_record.digest,
            aos_hub_db::db::OCI_ADMIN_MAX_PAGE_SIZE,
            query.cursor.as_deref(),
        )
        .await
    else {
        return Rendered::NotFound;
    };
    let authority = svc
        .container_distribution_authority(registry.id)
        .await
        .ok()
        .flatten();
    let session = session_indicator(svc, headers).await;
    Rendered::Html(container_browse_pages::tag(
        &registry,
        status.as_ref(),
        &repository,
        &tag_record,
        &manifest,
        &page.items,
        authority.as_deref(),
        page.next_cursor.as_deref(),
        started,
        &session,
    ))
}

/// Shows one immutable OCI manifest and its runnable platform projections.
pub async fn container_manifest(
    svc: &RpcService,
    headers: &HeaderMap,
    slug: &str,
    query: &BrowseQuery,
) -> Rendered {
    if let Some(limited) = browse_rate_limited(svc, headers).await {
        return limited;
    }
    let (Some(repository), Some(digest)) = (query.repository.as_deref(), query.digest.as_deref())
    else {
        return Rendered::NotFound;
    };
    let (Ok(repository), Ok(digest)) = (
        aos_oci_types::RepositoryName::parse(repository),
        aos_oci_types::Sha256Digest::parse(digest),
    ) else {
        return Rendered::NotFound;
    };
    let reference = aos_oci_types::ManifestReference::Digest(digest);
    let started = Instant::now();
    let Some((registry, status)) = load_visible(svc, headers, slug).await else {
        return Rendered::NotFound;
    };
    if !svc.container_rollout.pull {
        return Rendered::PageUnavailable("Container browsing is not enabled for this Hub.");
    }
    let context = if let Some(release) = query.release.as_deref() {
        let context = match ReleaseContext::load(&svc.db, registry.id, Some(release), false).await {
            Ok(context) => context,
            Err(response) => return response,
        };
        let Ok(roots) = svc.db.list_release_browse_containers(registry.id).await else {
            return Rendered::ServiceUnavailable;
        };
        if !roots.iter().any(|root| {
            root.repository == repository
                && root.digest == digest
                && Some(root.release.as_str()) == context.selected()
        }) {
            return Rendered::NotFound;
        }
        Some(context)
    } else {
        None
    };
    let Ok(Some(manifest)) = svc
        .db
        .oci_admin_manifest(registry.id, &repository, &reference)
        .await
    else {
        return Rendered::NotFound;
    };
    let Ok(page) = svc
        .db
        .list_oci_admin_platforms(
            registry.id,
            &repository,
            manifest.digest,
            aos_hub_db::db::OCI_ADMIN_MAX_PAGE_SIZE,
            query.cursor.as_deref(),
        )
        .await
    else {
        return Rendered::NotFound;
    };
    let authority = svc
        .container_distribution_authority(registry.id)
        .await
        .ok()
        .flatten();
    let session = session_indicator(svc, headers).await;
    Rendered::Html(container_browse_pages::manifest(
        &registry,
        status.as_ref(),
        &repository,
        &manifest,
        &page.items,
        authority.as_deref(),
        page.next_cursor.as_deref(),
        context.as_ref(),
        started,
        &session,
    ))
}
