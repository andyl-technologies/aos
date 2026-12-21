//! The JSON read API under `/-/api/`.
//!
//! Registry reads pass no session, and most pass no bearer token either, so
//! only public resources resolve. The documentation reads accept a bearer token.

use aos_hub_api as pb;

use super::{BrowseQuery, Rendered};
use crate::service::RpcService;

/// Map any read error to a browse miss, and `None` to a miss.
fn or_not_found<T>(result: Result<T, crate::service::RpcError>) -> Option<T> {
    result.ok()
}

/// `GET /{slug}/-/api/objects` for a public cache: the object list (JSON).
pub async fn api_cache_objects(svc: &RpcService, slug: &str, query: &BrowseQuery) -> Rendered {
    // Public-only, like the registry `/-/api/…` reads.
    let Some(cache) = svc.db.binary_cache_by_slug(slug).await.ok().flatten() else {
        return Rendered::NotFound;
    };
    if cache.visibility != "public" || cache.deleted_at.is_some() {
        return Rendered::NotFound;
    }
    // A suspended (soft-deleted) org hides even its public caches, matching the
    // HTML pages' `can_read_cache` gate.
    if let Some(org_id) = cache.org_id
        && !matches!(svc.db.org_is_active(org_id).await, Ok(true))
    {
        return Rendered::NotFound;
    }
    let objects = match query.q.as_deref().filter(|q| !q.is_empty()) {
        Some(q) => {
            svc.db
                .search_normalized_cache_objects(cache.id, q, 500)
                .await
        }
        None => svc.db.list_normalized_cache_objects(cache.id, 500).await,
    }
    .unwrap_or_default();
    let objects: Vec<_> = objects
        .iter()
        .map(|o| {
            serde_json::json!({
                "storeHash": o.store_hash,
                "storeName": o.store_name,
                "narUrl": o.nar_url,
                "narSize": o.nar_size,
                "fileSize": o.file_size,
                "compression": o.compression,
                "references": o.references,
            })
        })
        .collect();
    json(&serde_json::json!({ "objects": objects }))
}

// The machine `/-/api/…` reads are public-only: each passes `None` auth to the
// service read methods (no session cookie and no bearer is forwarded), so only
// `public` registries resolve — the same shape the Worker served before.

/// Fetch one registry by slug for the JSON API, or a browse miss.
async fn registry(svc: &RpcService, slug: &str) -> Option<pb::Registry> {
    registry_with_auth(svc, None, slug).await
}

/// Applies the existing registry read policy to bearer-only documentation APIs.
async fn registry_with_auth(
    svc: &RpcService,
    auth: Option<&str>,
    slug: &str,
) -> Option<pb::Registry> {
    or_not_found(
        svc.get_registry(
            auth,
            pb::GetRegistryRequest {
                slug: slug.to_string(),
            },
        )
        .await,
    )
    .and_then(|r| r.registry)
}

/// Serialize a serde value as a JSON [`Rendered`], or a miss on failure.
fn json<T: serde::Serialize>(value: &T) -> Rendered {
    match serde_json::to_string(value) {
        Ok(body) => Rendered::Json(body),
        Err(_) => Rendered::NotFound,
    }
}

/// `GET /{slug}/-/api/registry` — registry metadata + index freshness (JSON).
pub async fn api_registry(svc: &RpcService, slug: &str) -> Rendered {
    match registry(svc, slug).await {
        Some(registry) => json(&serde_json::json!({
            "slug": registry.slug,
            "index_state": registry.index_state,
            "registry": registry,
        })),
        None => Rendered::NotFound,
    }
}

/// `GET /{slug}/-/api/packages` — the package list (JSON).
pub async fn api_packages(svc: &RpcService, slug: &str) -> Rendered {
    if registry(svc, slug).await.is_none() {
        return Rendered::NotFound;
    }
    match or_not_found(
        svc.list_packages(
            None,
            pb::ListPackagesRequest {
                slug: slug.to_string(),
                ..Default::default()
            },
        )
        .await,
    ) {
        Some(resp) => json(&resp.packages),
        None => Rendered::NotFound,
    }
}

/// `GET /{slug}/-/api/packages/{name}` — one package's detail (JSON).
pub async fn api_package(svc: &RpcService, slug: &str, name: &str) -> Rendered {
    if registry(svc, slug).await.is_none() {
        return Rendered::NotFound;
    }
    match or_not_found(
        svc.get_package(
            None,
            pb::GetPackageRequest {
                slug: slug.to_string(),
                name: name.to_string(),
            },
        )
        .await,
    )
    .and_then(|r| r.package)
    {
        Some(package) => json(&package),
        None => Rendered::NotFound,
    }
}

/// `GET /{slug}/-/api/docs/search` — ranked documentation results (JSON).
pub async fn api_documentation_search(
    svc: &RpcService,
    auth: Option<&str>,
    slug: &str,
    query: &BrowseQuery,
) -> Rendered {
    if registry_with_auth(svc, auth, slug).await.is_none() {
        return Rendered::NotFound;
    }
    match svc
        .search_package_documentation(
            auth,
            pb::SearchPackageDocumentationRequest {
                registry: slug.to_string(),
                query: query.query().unwrap_or_default().to_string(),
                kind: query.kind.clone().unwrap_or_default(),
                page_size: query.page_size.unwrap_or_default(),
                page_token: query.page_token.clone().unwrap_or_default(),
            },
        )
        .await
    {
        Ok(response) => json(&response),
        Err(_) => Rendered::NotFound,
    }
}

/// `GET /{slug}/-/api/docs/{package}/{version}/{platform}` — canonical JSON.
pub async fn api_documentation(
    svc: &RpcService,
    auth: Option<&str>,
    slug: &str,
    package: &str,
    version: &str,
    platform: &str,
) -> Rendered {
    if registry_with_auth(svc, auth, slug).await.is_none() {
        return Rendered::NotFound;
    }
    let Some(response) = or_not_found(
        svc.get_package_documentation(
            auth,
            pb::GetPackageDocumentationRequest {
                registry: slug.to_string(),
                package: package.to_string(),
                version: version.to_string(),
                platform: platform.to_string(),
                release: String::new(),
            },
        )
        .await,
    ) else {
        return Rendered::NotFound;
    };
    match String::from_utf8(response.canonical_json) {
        Ok(canonical_json) => Rendered::Json(canonical_json),
        Err(_) => Rendered::NotFound,
    }
}

/// `GET /{slug}/-/api/v1/packages/{package}/documentation` — selected JSON.
pub async fn api_package_documentation(
    svc: &RpcService,
    auth: Option<&str>,
    slug: &str,
    package: &str,
    query: &BrowseQuery,
) -> Rendered {
    let Some(response) = or_not_found(
        svc.get_package_documentation(
            auth,
            pb::GetPackageDocumentationRequest {
                registry: slug.to_string(),
                package: package.to_string(),
                version: query.version.clone().unwrap_or_default(),
                platform: query.platform.clone().unwrap_or_default(),
                release: query.release.clone().unwrap_or_default(),
            },
        )
        .await,
    ) else {
        return Rendered::NotFound;
    };
    match String::from_utf8(response.canonical_json) {
        Ok(body) => Rendered::RevalidatedJson {
            body,
            etag: response.etag,
        },
        Err(_) => Rendered::NotFound,
    }
}

/// `GET /{slug}/-/api/v1/packages/{package}/abilities` — signed reference JSON.
pub async fn api_package_ability_reference(
    svc: &RpcService,
    auth: Option<&str>,
    slug: &str,
    package: &str,
    query: &BrowseQuery,
) -> Rendered {
    let Some(response) = or_not_found(
        svc.get_package_ability_reference(
            auth,
            pb::GetPackageAbilityReferenceRequest {
                registry: slug.to_string(),
                package: package.to_string(),
                version: query.version.clone().unwrap_or_default(),
                platform: query.platform.clone().unwrap_or_default(),
                release: query.release.clone().unwrap_or_default(),
            },
        )
        .await,
    ) else {
        return Rendered::NotFound;
    };
    match String::from_utf8(response.canonical_json) {
        Ok(body) => Rendered::RevalidatedJson {
            body,
            etag: response.etag,
        },
        Err(_) => Rendered::NotFound,
    }
}

/// `GET /{slug}/-/api/v1/abilities` — canonical release ability graph JSON.
pub async fn api_release_ability_graph(
    svc: &RpcService,
    auth: Option<&str>,
    slug: &str,
    query: &BrowseQuery,
) -> Rendered {
    let Some(response) = or_not_found(
        svc.get_release_ability_graph(
            auth,
            pb::GetReleaseAbilityGraphRequest {
                registry: slug.to_string(),
                release: query.release.clone().unwrap_or_default(),
                platform: query.platform.clone().unwrap_or_default(),
            },
        )
        .await,
    ) else {
        return Rendered::NotFound;
    };
    match String::from_utf8(response.canonical_json) {
        Ok(body) => Rendered::RevalidatedJson {
            body,
            etag: response.etag,
        },
        Err(_) => Rendered::NotFound,
    }
}

/// `GET /{slug}/-/api/v1/packages/{package}/options` — structured options.
pub async fn api_package_options(
    svc: &RpcService,
    auth: Option<&str>,
    slug: &str,
    package: &str,
    query: &BrowseQuery,
) -> Rendered {
    let response = svc
        .list_package_options_at_release(
            auth,
            pb::ListPackageOptionsRequest {
                registry: slug.to_string(),
                package: package.to_string(),
                version: query.version.clone().unwrap_or_default(),
                platform: query.platform.clone().unwrap_or_default(),
                prefix: query.prefix.clone().unwrap_or_default(),
                owner: query.owner.clone().unwrap_or_default(),
                r#type: query.option_type.clone().unwrap_or_default(),
                extensible: query.extensible,
                page_size: query.page_size.unwrap_or(1_000),
                page_token: query.page_token.clone().unwrap_or_default(),
            },
            query.release.as_deref(),
        )
        .await;
    match or_not_found(response) {
        Some(response) => json(&response),
        None => Rendered::NotFound,
    }
}

/// `GET /{slug}/-/api/v1/packages/{package}/options/{path}` — one option.
pub async fn api_package_option(
    svc: &RpcService,
    auth: Option<&str>,
    slug: &str,
    package: &str,
    display_path: &str,
    query: &BrowseQuery,
) -> Rendered {
    if registry_with_auth(svc, auth, slug).await.is_none() {
        return Rendered::NotFound;
    }
    let Some(registry) = svc.db.registry_by_slug(slug).await.ok().flatten() else {
        return Rendered::NotFound;
    };
    let Ok((_locator, document)) = svc
        .load_native_documentation_for_registry(
            registry.id,
            package,
            query.version.as_deref().unwrap_or(""),
            query.platform.as_deref().unwrap_or(""),
            query.release.as_deref(),
        )
        .await
    else {
        return Rendered::NotFound;
    };
    let mut options = document
        .options()
        .iter()
        .filter(|option| option.path.join(".") == display_path);
    let Some(option) = options.next() else {
        return Rendered::NotFound;
    };
    if options.next().is_some() {
        return Rendered::NotFound;
    }
    json(&option)
}

/// `GET /{slug}/-/api/v1/packages/{package}/compare` — semantic comparison.
pub async fn api_documentation_compare(
    svc: &RpcService,
    auth: Option<&str>,
    slug: &str,
    package: &str,
    query: &BrowseQuery,
) -> Rendered {
    let (Some(from), Some(to), Some(platform)) = (
        query.from.as_deref(),
        query.to.as_deref(),
        query.platform.as_deref(),
    ) else {
        return Rendered::NotFound;
    };
    match or_not_found(
        svc.compare_package_documentation(
            auth,
            pb::ComparePackageDocumentationRequest {
                registry: slug.to_string(),
                package: package.to_string(),
                from_version: from.to_string(),
                to_version: to.to_string(),
                platform: platform.to_string(),
            },
        )
        .await,
    ) {
        Some(response) => match String::from_utf8(response.canonical_comparison_json) {
            Ok(body) => Rendered::Json(body),
            Err(_) => Rendered::NotFound,
        },
        None => Rendered::NotFound,
    }
}

/// `GET /{slug}/-/api/v1/documentation/{sha256}` — immutable canonical object.
pub async fn api_documentation_artifact(
    svc: &RpcService,
    auth: Option<&str>,
    slug: &str,
    digest: &str,
) -> Rendered {
    match or_not_found(
        svc.get_documentation_artifact(
            auth,
            pb::GetDocumentationArtifactRequest {
                registry: slug.to_string(),
                document_sha256: digest.to_string(),
            },
        )
        .await,
    ) {
        Some(response) => match String::from_utf8(response.canonical_json) {
            Ok(body) => Rendered::ImmutableJson {
                body,
                etag: response.etag,
            },
            Err(_) => Rendered::NotFound,
        },
        None => Rendered::NotFound,
    }
}

/// `GET /{slug}/-/api/docs/schema` — the native recursive declaration JSON Schema.
pub async fn api_documentation_schema(
    svc: &RpcService,
    auth: Option<&str>,
    slug: &str,
) -> Rendered {
    if registry_with_auth(svc, auth, slug).await.is_none() {
        return Rendered::NotFound;
    }
    let Ok(schema) = aos_module_docs::runtime::module_documentation_json_schema() else {
        return Rendered::ServiceUnavailable;
    };
    match String::from_utf8(schema) {
        Ok(schema) => Rendered::Json(schema),
        Err(_) => Rendered::ServiceUnavailable,
    }
}

/// `GET /{slug}/-/api/channels` — the channel list (JSON).
pub async fn api_channels(svc: &RpcService, slug: &str) -> Rendered {
    if registry(svc, slug).await.is_none() {
        return Rendered::NotFound;
    }
    match or_not_found(
        svc.list_channels(
            None,
            pb::ListChannelsRequest {
                slug: slug.to_string(),
                ..Default::default()
            },
        )
        .await,
    ) {
        Some(resp) => json(&resp.channels),
        None => Rendered::NotFound,
    }
}

/// `GET /{slug}/-/api/releases` — the release list (JSON).
pub async fn api_releases(svc: &RpcService, slug: &str) -> Rendered {
    if registry(svc, slug).await.is_none() {
        return Rendered::NotFound;
    }
    match or_not_found(
        svc.list_releases(
            None,
            pb::ListReleasesRequest {
                slug: slug.to_string(),
                ..Default::default()
            },
        )
        .await,
    ) {
        Some(resp) => json(&resp.releases),
        None => Rendered::NotFound,
    }
}
