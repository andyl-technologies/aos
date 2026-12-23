//! Resolves live dependencies (pins) affected by revoking grants or activating
//! network policy revisions.

use std::sync::LazyLock;

use aos_hub_api as pb;
use maud::{Html, html};

use super::estate::Estate;
use crate::service::RpcError;
use crate::web::console::manage::cx::{Cx, PAGE_SIZE, collect};
use crate::web::console::manage::form::{Choice, Field, Step};
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::values::Values;

/// Maximum pin impacts resolved in a single form submission.
pub(super) const LIMIT: usize = 100;

static FIELDS: LazyLock<Vec<&'static str>> = LazyLock::new(|| {
    (0..LIMIT)
        .map(|index| &*Box::leak(format!("pin_{index}").into_boxed_str()))
        .collect()
});

const RELEASE: &str = "release";

/// One live dependency and its available resolution choices.
pub(super) struct Dependency {
    impact: pb::TopologyPinImpact,
    label: String,
    choices: Vec<Choice>,
}

/// Loads each live dependency's exact label and replacement options.
///
/// # Errors
///
/// Returns failures reading referenced routes or endpoints.
pub(super) async fn load(
    cx: &Cx,
    estate: &Estate,
    impacts: &[pb::TopologyPinImpact],
    revision: Option<i64>,
) -> Result<Vec<Dependency>, PageError> {
    let mut dependencies = Vec::with_capacity(impacts.len().min(LIMIT));
    for impact in impacts.iter().take(LIMIT) {
        dependencies.push(match impact.target_kind.as_str() {
            "route" => route_dependency(cx, impact).await?,
            "endpoint" | "listener" => endpoint_dependency(cx, estate, impact, revision).await?,
            "placement" => placement_dependency(cx, impact).await,
            other => Dependency {
                impact: impact.clone(),
                label: format!("{} {}", ui::humanize(other), impact.target_stable_id),
                choices: Vec::new(),
            },
        });
    }
    Ok(dependencies)
}

async fn placement_dependency(cx: &Cx, impact: &pb::TopologyPinImpact) -> Dependency {
    let label = match parse_placement_target(impact) {
        Some((placement_id, fallback_name)) => {
            resolve_placement_label(cx, placement_id, fallback_name).await
        }
        None => format!("Replica {}", impact.target_stable_id),
    };
    Dependency {
        impact: impact.clone(),
        label,
        choices: vec![Choice::new(
            RELEASE,
            "Remove replica (must be offline and unused)",
        )],
    }
}

fn parse_placement_target(impact: &pb::TopologyPinImpact) -> Option<(i64, &str)> {
    if let Some(rest) = impact.target_stable_id.strip_prefix("placement:")
        && let Some((id_str, name)) = rest.split_once(':')
        && let Ok(id) = id_str.parse::<i64>()
    {
        return Some((id, name));
    }
    let id = impact
        .pin_id
        .strip_prefix("placement-pin:")?
        .parse::<i64>()
        .ok()?;
    Some((id, impact.target_stable_id.as_str()))
}

async fn resolve_placement_label(cx: &Cx, placement_id: i64, fallback_name: &str) -> String {
    let Ok(Some(record)) = cx.deps.db.surface_placement(placement_id).await else {
        return format!("Replica {fallback_name} (#{placement_id})");
    };
    let role = match record.derived_role.as_str() {
        "primary" => "primary",
        "shard" => "shard",
        "archive" => "archive",
        _ => "replica",
    };
    // Confirm caller read authorization via the service before exposing a slug.
    let slug = if let Some(registry_id) = record.registry_id {
        match cx.deps.db.registry_by_id(registry_id).await {
            Ok(Some(registry))
                if cx
                    .svc
                    .get_registry(
                        cx.auth(),
                        pb::GetRegistryRequest {
                            slug: registry.slug.clone(),
                        },
                    )
                    .await
                    .is_ok() =>
            {
                Some(registry.slug)
            }
            _ => None,
        }
    } else if let Some(cache_id) = record.cache_id {
        match cx.deps.db.binary_cache_by_id(cache_id).await {
            Ok(Some(cache))
                if cx
                    .svc
                    .get_binary_cache(
                        cx.auth(),
                        pb::GetBinaryCacheRequest {
                            cache_id: cache.slug.clone(),
                        },
                    )
                    .await
                    .is_ok() =>
            {
                Some(cache.slug)
            }
            _ => None,
        }
    } else {
        None
    };
    match slug {
        Some(slug) if record.name == role => format!("{slug} — {role}"),
        Some(slug) => format!("{slug} — {} ({role})", record.name),
        None => format!("Replica {} ({role}, #{placement_id})", record.name),
    }
}

async fn route_dependency(
    cx: &Cx,
    impact: &pb::TopologyPinImpact,
) -> Result<Dependency, PageError> {
    let route = match route(cx, &impact.target_stable_id).await {
        Ok(route) => route,
        Err(RpcError::NotFound(_) | RpcError::PermissionDenied(_)) => {
            return Ok(Dependency {
                impact: impact.clone(),
                label: format!("Route {} (hidden)", impact.target_stable_id),
                choices: vec![Choice::new(RELEASE, "Disable route")],
            });
        }
        Err(error) => return Err(error.into()),
    };

    let surface = route.spec.as_ref().and_then(|spec| spec.surface.clone());
    let siblings = collect(|page_token| {
        let surface = surface.clone();
        async move {
            cx.svc
                .list_routes(
                    cx.auth(),
                    pb::ListRoutesRequest {
                        surface,
                        page_size: PAGE_SIZE,
                        page_token,
                    },
                )
                .await
                .map(|page| (page.routes, page.next_page_token))
        }
    })
    .await?;
    let mut choices: Vec<Choice> = siblings
        .iter()
        .filter(|sibling| {
            sibling.stable_id != route.stable_id
                && sibling.spec.as_ref().is_some_and(|spec| spec.enabled)
        })
        .map(|sibling| {
            Choice::new(
                format!("route:{}", sibling.stable_id),
                format!("Replace with {}", sibling.canonical_rendered_url),
            )
        })
        .collect();
    choices.push(Choice::new(RELEASE, "Disable route"));
    Ok(Dependency {
        impact: impact.clone(),
        label: route.canonical_rendered_url,
        choices,
    })
}

async fn endpoint_dependency(
    cx: &Cx,
    estate: &Estate,
    impact: &pb::TopologyPinImpact,
    revision: Option<i64>,
) -> Result<Dependency, PageError> {
    let id = &impact.target_stable_id;
    let label = match estate.endpoint(id) {
        Some(endpoint) => estate.endpoint_address(endpoint),
        None => match endpoint(cx, id).await {
            Ok(endpoint) => estate.endpoint_address(&endpoint),
            Err(RpcError::NotFound(_) | RpcError::PermissionDenied(_)) => id.clone(),
            Err(error) => return Err(error.into()),
        },
    };
    let label = format!("Endpoint {label}");
    let mut choices = Vec::new();
    match endpoint_generations(cx, &impact.target_stable_id).await {
        Ok(generations) => {
            choices.extend(
                generations
                    .iter()
                    .filter(|generation| {
                        let on = generation
                            .desired
                            .as_ref()
                            .map(|spec| spec.boundary_revision);
                        generation.generation != impact.target_generation
                            && revision.is_none_or(|wanted| on == Some(wanted))
                    })
                    .map(|generation| {
                        Choice::new(
                            format!("endpoint:{}", generation.generation),
                            format!("Switch to v{}", generation.generation),
                        )
                    }),
            );
        }
        Err(RpcError::NotFound(_) | RpcError::PermissionDenied(_)) => {}
        Err(error) => return Err(error.into()),
    }
    choices.push(Choice::new(RELEASE, "Delete endpoint (must be unused)"));
    Ok(Dependency {
        impact: impact.clone(),
        label,
        choices,
    })
}

async fn endpoint(cx: &Cx, id: &str) -> Result<pb::Endpoint, RpcError> {
    cx.svc
        .get_endpoint(
            cx.auth(),
            pb::GetTopologyResourceRequest {
                stable_id: id.to_string(),
            },
        )
        .await?
        .endpoint
        .ok_or_else(|| RpcError::Unavailable("empty endpoint response".into()))
}

async fn route(cx: &Cx, id: &str) -> Result<pb::Route, RpcError> {
    cx.svc
        .get_route(
            cx.auth(),
            pb::GetTopologyResourceRequest {
                stable_id: id.to_string(),
            },
        )
        .await?
        .route
        .ok_or_else(|| RpcError::Unavailable("empty route response".into()))
}

/// Translates release precondition errors into actionable guidance.
pub(super) fn explain(error: RpcError) -> RpcError {
    match error {
        RpcError::FailedPrecondition(message) if message.contains("endpoint release requires") => {
            RpcError::FailedPrecondition(
                "Endpoint is still referenced by routes, gateways, or defaults. Switch to another version or remove references first."
                    .to_string(),
            )
        }
        RpcError::FailedPrecondition(message) if message.contains("placement release requires") => {
            RpcError::FailedPrecondition(
                "Replica must be offline and unused before removal. Take it offline on its registry or cache first."
                    .to_string(),
            )
        }
        error => error,
    }
}

/// Lists all generations of an endpoint.
///
/// # Errors
///
/// Returns the service failure.
pub(super) async fn endpoint_generations(
    cx: &Cx,
    endpoint_id: &str,
) -> Result<Vec<pb::EndpointGeneration>, RpcError> {
    collect(|page_token| async move {
        cx.svc
            .list_endpoint_generations(
                cx.auth(),
                pb::ListEndpointGenerationsRequest {
                    endpoint_id: endpoint_id.to_string(),
                    page_size: PAGE_SIZE,
                    page_token,
                },
            )
            .await
            .map(|page| (page.generations, page.next_page_token))
    })
    .await
}

/// Builds the step asking how to resolve each live dependency.
pub(super) fn step(dependencies: &[Dependency]) -> Step {
    let step = Step::new("Affected resources");
    dependencies
        .iter()
        .zip(FIELDS.iter())
        .fold(step, |step, (dependency, name)| {
            // Never preselect a release action that disables live traffic.
            step.field(
                Field::select(name, &dependency.label, dependency.choices.clone()).required(),
            )
        })
}

/// Formats selected dependency resolutions for the review screen.
pub(super) fn describe(dependencies: &[Dependency], values: &Values) -> Vec<(String, String)> {
    dependencies
        .iter()
        .zip(FIELDS.iter())
        .map(|(dependency, name)| {
            let answer = values.get(name);
            let outcome = dependency
                .choices
                .iter()
                .find(|choice| choice.value == answer)
                .map_or_else(String::new, |choice| choice.label.clone());
            (dependency.label.clone(), outcome)
        })
        .collect()
}

/// Converts submitted selections into service [`pb::PinResolution`] entries.
///
/// # Errors
///
/// Returns field corrections or failures loading replacement resources.
pub(super) async fn resolve(
    cx: &Cx,
    dependencies: &[Dependency],
    values: &Values,
) -> Result<Vec<pb::PinResolution>, ActionError> {
    use pb::pin_resolution::Resolution;

    let mut resolutions = Vec::with_capacity(dependencies.len());
    for (dependency, name) in dependencies.iter().zip(FIELDS.iter()) {
        let answer = values.get(name);
        if !dependency
            .choices
            .iter()
            .any(|choice| choice.value == answer)
        {
            return Err(ActionError::field(name, "Select an action."));
        }

        let impact = &dependency.impact;
        let source = impact.expected_source_resource_version.clone();
        let resolution = if let Some(id) = answer.strip_prefix("route:") {
            let replacement = route(cx, id).await?;
            Resolution::ReplaceRoute(pb::ReplaceRoutePinResolution {
                replacement_route: Some(pb::PinResolutionTarget {
                    resource_kind: "route".to_string(),
                    resource_stable_id: replacement.stable_id,
                    resource_generation: replacement.configuration_generation,
                    configuration_digest: replacement.configuration_digest,
                    expected_resource_version: replacement.resource_version,
                }),
                expected_source_resource_version: source,
            })
        } else if let Some(generation) = answer.strip_prefix("endpoint:") {
            let endpoint = &impact.target_stable_id;
            let replacement = endpoint_generations(cx, endpoint)
                .await?
                .into_iter()
                .find(|candidate| candidate.generation.to_string() == generation)
                .ok_or_else(|| {
                    ActionError::field(name, "Endpoint version no longer exists. Select another.")
                })?;
            Resolution::MoveEndpoint(pb::MoveEndpointPinResolution {
                replacement_endpoint: Some(pb::PinResolutionTarget {
                    resource_kind: "endpoint".to_string(),
                    resource_stable_id: endpoint.clone(),
                    resource_generation: replacement.generation,
                    configuration_digest: replacement.content_digest,
                    expected_resource_version: source.clone(),
                }),
                expected_source_resource_version: source,
            })
        } else {
            Resolution::Release(pb::ReleasePinResolution {
                expected_source_resource_version: source,
            })
        };
        resolutions.push(pb::PinResolution {
            pin_id: impact.pin_id.clone(),
            resolution: Some(resolution),
        });
    }
    Ok(resolutions)
}

/// Deduplicates live pin impacts across grants.
pub(super) fn live(grants: &[pb::ConsumerScopeGrant]) -> Vec<pb::TopologyPinImpact> {
    let mut impacts: Vec<pb::TopologyPinImpact> = grants
        .iter()
        .flat_map(|grant| grant.live_pin_impacts.iter().cloned())
        .collect();
    impacts.sort_by(|left, right| left.pin_id.cmp(&right.pin_id));
    impacts.dedup_by(|left, right| left.pin_id == right.pin_id);
    impacts
}

/// Summarizes live dependencies by canonical kind.
pub(super) fn summary(impacts: &[pb::TopologyPinImpact]) -> String {
    let count = |kinds: &[&str]| {
        impacts
            .iter()
            .filter(|impact| kinds.contains(&impact.target_kind.as_str()))
            .count()
    };
    let named = [
        (count(&["route"]), "route", "routes"),
        (count(&["endpoint", "listener"]), "endpoint", "endpoints"),
        (count(&["placement"]), "replica", "replicas"),
        (count(&["gateway"]), "gateway", "gateways"),
    ];
    let known: usize = named.iter().map(|(count, ..)| count).sum();
    let mut parts: Vec<String> = named
        .iter()
        .filter(|(count, ..)| *count > 0)
        .map(|(count, one, many)| format!("{count} {}", if *count == 1 { one } else { many }))
        .collect();
    match impacts.len() - known {
        0 => {}
        1 => parts.push("1 other".to_string()),
        others => parts.push(format!("{others} others")),
    }

    match parts.as_slice() {
        [] => "None".to_string(),
        [only] => only.clone(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

/// Renders a blocker notice when dependency count exceeds [`LIMIT`].
pub(super) fn too_many(count: usize) -> Option<Html> {
    (count > LIMIT).then(|| {
        ui::note(
            Tone::Warn,
            "Too many dependencies",
            html! { p { (count) " live dependencies exceed single-change limit (" (LIMIT) "). Migrate or disable some first." } },
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refusals_to_release_say_what_to_do() {
        let refused = RpcError::FailedPrecondition("endpoint release requires x".into());
        let RpcError::FailedPrecondition(message) = explain(refused) else {
            panic!("expected the same kind of error");
        };
        assert!(message.contains("Switch to another version"));
    }

    fn impact(id: &str, kind: &str) -> pb::TopologyPinImpact {
        pb::TopologyPinImpact {
            pin_id: id.into(),
            target_kind: kind.into(),
            ..Default::default()
        }
    }

    #[test]
    fn dependencies_are_counted_once_and_named_by_kind() {
        let grant = |impacts: Vec<_>| pb::ConsumerScopeGrant {
            live_pin_impacts: impacts,
            ..Default::default()
        };
        let live = live(&[
            grant(vec![impact("b", "route"), impact("a", "endpoint")]),
            grant(vec![impact("b", "route"), impact("c", "route")]),
        ]);
        assert_eq!(live.len(), 3);
        assert_eq!(summary(&live), "2 routes and 1 endpoint");
        assert_eq!(summary(&[]), "None");
        assert_eq!(summary(&[impact("x", "job")]), "1 other");
    }

    #[test]
    fn placement_targets_parse_id_and_name() {
        let pin = pb::TopologyPinImpact {
            pin_id: "placement-pin:42".into(),
            target_kind: "placement".into(),
            target_stable_id: "placement:42:primary".into(),
            ..Default::default()
        };
        assert_eq!(parse_placement_target(&pin), Some((42, "primary")));
    }

    #[test]
    fn turning_traffic_off_is_never_preselected() {
        let dependency = |choices| Dependency {
            impact: impact("a", "route"),
            label: "https://example.com".into(),
            choices,
        };
        let html = |dependencies: &[Dependency]| {
            crate::web::console::manage::form::Form::new("Test", "/")
                .step(step(dependencies))
                .render("", &Values::default(), &Default::default())
                .into_string()
        };
        let release = Choice::new(RELEASE, "Disable route");
        let alone = html(&[dependency(vec![release.clone()])]);
        assert!(!alone.contains("value=\"release\" selected"), "{alone}");
        let several = html(&[dependency(vec![Choice::new("route:x", "Replace"), release])]);
        assert!(!several.contains("value=\"release\" selected"), "{several}");
    }
}
