//! Wording and lookups shared by the cache and cleanup pages.

use std::collections::BTreeSet;

use aos_hub_api as pb;
use maud::{Html, html};

use crate::service::RpcError;
use crate::web::console::manage::cx::{Cx, collect};
use crate::web::console::manage::form::Choice;
use crate::web::console::manage::problem::PageError;

/// Largest page the service returns; used when following a list to its end.
pub(in super::super) const FULL_PAGE: u32 = 500;

/// Formats a size with the largest unit that keeps it readable.
pub(in super::super) fn bytes(amount: u64) -> String {
    const UNITS: [&str; 5] = ["KiB", "MiB", "GiB", "TiB", "PiB"];
    if amount < 1_024 {
        return format!("{amount} B");
    }

    // Tenths are computed on integers so large totals never lose precision.
    let mut divisor = 1_024_u64;
    let mut unit = UNITS[0];
    for next in &UNITS[1..] {
        if amount / divisor < 1_024 {
            break;
        }
        divisor *= 1_024;
        unit = next;
    }
    let whole = amount / divisor;
    let tenth = u128::from(amount % divisor) * 10 / u128::from(divisor);
    if whole >= 100 || tenth == 0 {
        format!("{whole} {unit}")
    } else {
        format!("{whole}.{tenth} {unit}")
    }
}

/// Formats a count with its noun, such as "1 object" or "12 objects".
pub(in super::super) fn count(amount: u64, noun: &str) -> String {
    format!("{amount} {noun}{}", if amount == 1 { "" } else { "s" })
}

/// Formats how much of a limit is used, such as "12 GiB of 50 GiB (24%)".
pub(in super::super) fn usage(used: &str, limit: &str, amount: u64, total: u64) -> String {
    if total == 0 {
        return format!("{used} of {limit}");
    }
    let percent = u128::from(amount) * 100 / u128::from(total);
    format!("{used} of {limit} ({percent}%)")
}

/// Extracts the identifying hash from a store path, object name, or bare hash.
///
/// Accepts what people have at hand:
///
/// ```text
/// /nix/store/<hash>-hello-2.12/bin/hello
/// <hash>-hello-2.12
/// <hash>.narinfo
/// <hash>
/// ```
pub(in super::super) fn store_hash(input: &str) -> Option<String> {
    const LENGTH: usize = 32;
    let input = input.trim();
    let name = input.strip_prefix("/nix/store/").unwrap_or(input);
    let hash = name.get(..LENGTH)?;

    // Nix's base-32 alphabet leaves out e, o, t, and u.
    let is_hash = hash.bytes().all(|byte| {
        byte.is_ascii_digit()
            || (byte.is_ascii_lowercase() && !matches!(byte, b'e' | b'o' | b't' | b'u'))
    });
    let ends = name[LENGTH..]
        .chars()
        .next()
        .is_none_or(|next| matches!(next, '-' | '.' | '/'));
    (is_hash && ends).then(|| hash.to_string())
}

/// Returns the search text for a query that may be a full store path.
pub(in super::super) fn search_text(input: &str) -> String {
    store_hash(input).unwrap_or_else(|| input.trim().to_string())
}

/// Loads one stored object, or `None` when the cache doesn't hold it.
///
/// # Errors
///
/// Returns the service failure.
pub(in super::super) async fn find_object(
    cx: &Cx,
    hash: &str,
) -> Result<Option<pb::CacheObject>, PageError> {
    let request = pb::GetCacheObjectRequest {
        cache_id: cx.cache_slug()?.to_string(),
        store_hash: hash.to_string(),
    };
    Ok(cx.svc.get_cache_object(cx.auth(), request).await?.object)
}

/// Links to an object's details on the objects page.
pub(in super::super) fn object_href(cx: &Cx, hash: &str) -> String {
    crate::web::console::manage::cx::with_query(&cx.page_href("objects"), &[("object", hash)])
}

/// Renders an object as its name over its hash, linked to its details.
pub(in super::super) fn object_link(cx: &Cx, hash: &str, name: &str) -> Html {
    html! {
        a href=(object_href(cx, hash)) {
            @if name.is_empty() { code { (hash) } } @else { (name) }
        }
        @if !name.is_empty() { div.dim { code { (hash.get(..12).unwrap_or(hash)) "…" } } }
    }
}

/// Explains one reason an object is kept.
pub(in super::super) fn reason(reason: &pb::RootReason) -> String {
    let registry = &reason.registry_id;
    match reason.source_kind.as_str() {
        "manual" => "Pinned by hand, until someone removes the pin".to_string(),
        "lease" => "Pinned by hand, for a limited time".to_string(),
        "registry_catalog" => format!("In the current catalog of {registry}"),
        "channel" => format!("In a release that a channel of {registry} points to"),
        "release" => format!("In a release of {registry} that its keep rule covers"),
        _ if registry.is_empty() => "Kept by this cache".to_string(),
        _ => format!("Kept for {registry}"),
    }
}

/// Lists every registry the viewer can see, ordered by path.
///
/// # Errors
///
/// Returns the service failure.
pub(in super::super) async fn registries(cx: &Cx) -> Result<Vec<pb::Registry>, RpcError> {
    let mut registries = collect(|page_token| async move {
        let request = pb::ListRegistriesRequest {
            page_size: FULL_PAGE,
            page_token,
        };
        let page = cx.svc.list_registries(cx.auth(), request).await?;
        Ok((page.registries, page.next_page_token))
    })
    .await?;
    registries.sort_by(|left, right| left.slug.cmp(&right.slug));
    Ok(registries)
}

/// Turns registries into choices, with this organization's own first.
pub(in super::super) fn registry_choices(
    registries: &[pb::Registry],
    organization: &str,
) -> Vec<Choice> {
    let own = |registry: &pb::Registry| {
        registry
            .slug
            .split_once('/')
            .is_some_and(|(owner, _)| owner == organization)
    };
    let mut ordered: Vec<_> = registries.iter().collect();
    ordered.sort_by_key(|registry| !own(registry));

    ordered
        .into_iter()
        .map(|registry| {
            let label = if registry.name.is_empty() || registry.name == registry.slug {
                registry.slug.clone()
            } else {
                format!("{} ({})", registry.name, registry.slug)
            };
            let group = if own(registry) {
                "This organization"
            } else {
                "Other organizations"
            };
            Choice::new(registry.slug.clone(), label).group(group)
        })
        .collect()
}

/// Finds the keep rules that were removed but that the service still lists.
///
/// The service keeps a removed rule's record so that its extra time can run
/// out, and its messages don't say which records those are. Presenting one as
/// a live rule would claim protection that has ended.
///
/// Callers must have listed rules through the service first, which is where
/// access is checked.
///
/// # Errors
///
/// Returns a database failure.
pub(in super::super) async fn removed_rules(cx: &Cx) -> Result<BTreeSet<String>, RpcError> {
    let slug = cx
        .cache_slug()
        .map_err(|_| RpcError::NotFound("cache".into()))?;
    let database = &cx.deps.db;
    let Some(cache) = database
        .binary_cache_by_slug(slug)
        .await
        .map_err(RpcError::internal)?
    else {
        return Ok(BTreeSet::new());
    };
    let records = database
        .list_cache_retention_subscriptions_topology(cache.id)
        .await
        .map_err(RpcError::internal)?;
    Ok(records
        .into_iter()
        .filter(|record| !record.enabled || record.retired_at.is_some())
        .map(|record| record.id.to_string())
        .collect())
}

/// Drops removed keep rules, and registries that nothing else connects.
///
/// # Errors
///
/// Returns a database failure.
pub(super) async fn live_integrations(
    cx: &Cx,
    mut integrations: Vec<pb::CacheIntegration>,
) -> Result<Vec<pb::CacheIntegration>, RpcError> {
    let removed = removed_rules(cx).await?;
    integrations.retain_mut(|integration| {
        integration.retention = integration
            .retention
            .take()
            .filter(|rule| !removed.contains(&rule.subscription_id));
        integration.retention.is_some()
            || integration.population.is_some()
            || !integration.publications.is_empty()
    });
    Ok(integrations)
}

/// Lists every registry connected to this cache.
///
/// # Errors
///
/// Returns the service failure.
pub(in super::super) async fn integrations(
    cx: &Cx,
) -> Result<Vec<pb::CacheIntegration>, PageError> {
    let slug = cx.cache_slug()?;
    let listed = collect(|page_token| async move {
        let request = pb::ListCacheRegistryIntegrationsRequest {
            cache_id: slug.to_string(),
            page_size: FULL_PAGE,
            page_token,
        };
        let page = cx
            .svc
            .list_cache_registry_integrations(cx.auth(), request)
            .await?;
        Ok((page.integrations, page.next_page_token))
    })
    .await?;
    Ok(live_integrations(cx, listed).await?)
}

/// Loads the routes, placements, and running work of this cache.
///
/// Returns `None` when the viewer may not see delivery details.
///
/// # Errors
///
/// Returns service failures other than a refusal.
pub(in super::super) async fn topology(
    cx: &Cx,
) -> Result<Option<pb::GetSurfaceTopologyResponse>, PageError> {
    use pb::surface_ref::Target;
    let request = pb::GetSurfaceTopologyRequest {
        surface: Some(pb::SurfaceRef {
            target: Some(Target::CacheSlug(cx.cache_slug()?.to_string())),
        }),
    };
    match cx.svc.get_surface_topology(cx.auth(), request).await {
        Ok(topology) => Ok(Some(topology)),
        Err(error) if matches!(error.code(), "permission_denied" | "not_found") => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// Picks the address clients should use.
///
/// An advertised address wins, because that is the one registries hand out.
pub(in super::super) fn client_url(topology: &pb::GetSurfaceTopologyResponse) -> Option<&str> {
    let usable = |route: &&pb::Route| {
        route.spec.as_ref().is_some_and(|spec| spec.enabled)
            && !route.canonical_rendered_url.is_empty()
    };
    let advertised = |route: &&pb::Route| {
        topology
            .route_advertisements
            .iter()
            .any(|advertisement| advertisement.route_id == route.stable_id)
    };
    topology
        .routes
        .iter()
        .filter(usable)
        .find(advertised)
        .or_else(|| topology.routes.iter().find(usable))
        .map(|route| route.canonical_rendered_url.trim_end_matches('/'))
}

/// Reports work that started, or the reason it failed at once.
///
/// Some operations finish inside the request, so a failure is only visible in
/// the returned state.
///
/// # Errors
///
/// Returns a failed-precondition error with `advice` when the work failed.
pub(in super::super) fn started(
    response: pb::OperationResponse,
    advice: &str,
) -> Result<pb::OperationRef, RpcError> {
    let operation = response
        .operation
        .ok_or_else(|| RpcError::Unavailable("the Hub didn't say what it started".into()))?;
    if operation.state == "failed" {
        return Err(RpcError::FailedPrecondition(advice.to_string()));
    }
    Ok(operation)
}

#[cfg(test)]
mod tests {
    use super::*;

    const HASH: &str = "0123456789abcdfghijklmnpqrsvwxyz";

    #[test]
    fn sizes_use_one_decimal_only_when_it_helps() {
        assert_eq!(bytes(0), "0 B");
        assert_eq!(bytes(1_536), "1.5 KiB");
        assert_eq!(bytes(2_147_483_648), "2 GiB");
        assert_eq!(bytes(1_023 * 1_024), "1023 KiB");
        assert_eq!(bytes(u64::MAX), "16383 PiB");
    }

    #[test]
    fn hashes_are_found_in_every_form_people_paste() {
        for input in [
            HASH.to_string(),
            format!(" /nix/store/{HASH}-hello-2.12/bin/hello "),
            format!("{HASH}-hello"),
            format!("{HASH}.narinfo"),
        ] {
            assert_eq!(store_hash(&input).as_deref(), Some(HASH), "{input}");
        }
        assert_eq!(store_hash("hello"), None);
        assert_eq!(store_hash(&format!("{HASH}x")), None);
        assert_eq!(store_hash(&HASH.replace('0', "e")), None);
        assert_eq!(store_hash("éééééééééééééééééééééééééé"), None);
    }

    #[test]
    fn a_name_search_is_left_alone() {
        assert_eq!(search_text(" hello "), "hello");
        assert_eq!(search_text(&format!("/nix/store/{HASH}-hello")), HASH);
    }

    #[test]
    fn the_advertised_address_is_preferred() {
        let route = |id: &str, enabled: bool| pb::Route {
            stable_id: id.into(),
            canonical_rendered_url: format!("https://{id}.example/"),
            spec: Some(pb::RouteSpec {
                enabled,
                ..Default::default()
            }),
            ..Default::default()
        };
        let mut topology = pb::GetSurfaceTopologyResponse {
            routes: vec![route("off", false), route("a", true), route("b", true)],
            ..Default::default()
        };
        assert_eq!(client_url(&topology), Some("https://a.example"));

        topology.route_advertisements = vec![pb::RouteAdvertisement {
            route_id: "b".into(),
            ..Default::default()
        }];
        assert_eq!(client_url(&topology), Some("https://b.example"));
    }

    #[test]
    fn work_that_fails_at_once_is_an_error() {
        let response = |state: &str| pb::OperationResponse {
            operation: Some(pb::OperationRef {
                state: state.into(),
                ..Default::default()
            }),
        };
        assert!(started(response("failed"), "Because").is_err());
        assert!(started(response("pending"), "Because").is_ok());
    }
}
