//! Decides what happens to live traffic that depends on something being
//! withdrawn.
//!
//! The service calls each dependency a pin. It refuses to withdraw access or
//! switch a network policy while pins exist unless the plan says, for every
//! one of them, what replaces it. This module turns pins into one plain
//! question each and turns the answers back into exact resolutions.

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

/// Most dependencies one change can settle.
///
/// Beyond this, a form with one question each stops being something a person
/// can review, and the dependencies should be moved first.
pub(super) const LIMIT: usize = 100;

/// Field names must be static, so a fixed set is made once.
static FIELDS: LazyLock<Vec<&'static str>> = LazyLock::new(|| {
    (0..LIMIT)
        .map(|index| &*Box::leak(format!("pin_{index}").into_boxed_str()))
        .collect()
});

const RELEASE: &str = "release";

/// One dependency with the ways it can be settled.
pub(super) struct Dependency {
    impact: pb::TopologyPinImpact,
    label: String,
    choices: Vec<Choice>,
}

/// Loads each dependency's name and the alternatives that exist for it.
///
/// `revision` is the network policy version traffic must end up on, when the
/// change switches versions. Endpoint versions on any other are not offered.
///
/// # Errors
///
/// Returns a failure to read a dependency or its alternatives.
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
            "placement" => Dependency {
                impact: impact.clone(),
                label: "A copy of a registry or cache kept here".to_string(),
                choices: vec![Choice::new(
                    RELEASE,
                    "Remove the copy. It must already be offline and unused",
                )],
            },
            other => Dependency {
                impact: impact.clone(),
                label: format!("{} {}", ui::humanize(other), impact.target_stable_id),
                choices: Vec::new(),
            },
        });
    }
    Ok(dependencies)
}

async fn route_dependency(
    cx: &Cx,
    impact: &pb::TopologyPinImpact,
) -> Result<Dependency, PageError> {
    let route = match route(cx, &impact.target_stable_id).await {
        Ok(route) => route,
        // A viewer may manage this resource without seeing every consumer.
        Err(RpcError::NotFound(_) | RpcError::PermissionDenied(_)) => {
            return Ok(Dependency {
                impact: impact.clone(),
                label: "A URL you don't have access to".to_string(),
                choices: vec![Choice::new(RELEASE, "Turn the URL off")],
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
                format!("Use {} instead", sibling.canonical_rendered_url),
            )
        })
        .collect();
    choices.push(Choice::new(
        RELEASE,
        "Turn the URL off, with no replacement",
    ));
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
        // The Hub's operators see endpoints of organizations only one by one.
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
                            format!("Switch it to version {}", generation.generation),
                        )
                    }),
            );
        }
        Err(RpcError::NotFound(_) | RpcError::PermissionDenied(_)) => {}
        Err(error) => return Err(error.into()),
    }
    choices.push(Choice::new(
        RELEASE,
        "Delete the endpoint. Nothing else may use it",
    ));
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
        .ok_or_else(|| RpcError::Unavailable("the Hub returned an empty endpoint".into()))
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
        .ok_or_else(|| RpcError::Unavailable("the Hub returned an empty route".into()))
}

/// Rewords the service's refusal to delete something that is still in use.
pub(super) fn explain(error: RpcError) -> RpcError {
    match error {
        RpcError::FailedPrecondition(message) if message.contains("endpoint release requires") => {
            RpcError::FailedPrecondition(
                "An endpoint can be deleted only when no URL, gateway, or default uses it. Switch it to another version instead, or move what uses it first.".to_string(),
            )
        }
        RpcError::FailedPrecondition(message) if message.contains("placement release requires") => {
            RpcError::FailedPrecondition(
                "A copy can be removed only after it's offline and nothing reads from it. Take it offline on the page of its registry or cache first.".to_string(),
            )
        }
        error => error,
    }
}

/// Lists every version of an endpoint.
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

/// Builds the step that asks one question per dependency.
pub(super) fn step(dependencies: &[Dependency]) -> Step {
    let step = Step::new("Live traffic").about(
        "These are in use right now. Decide what happens to each one. Everything switches together, or not at all.",
    );
    dependencies
        .iter()
        .zip(FIELDS.iter())
        .fold(step, |step, (dependency, name)| {
            // Nothing is preselected, even with a single choice: the choice that
            // is always there turns live traffic off.
            step.field(
                Field::select(name, &dependency.label, dependency.choices.clone()).required(),
            )
        })
}

/// Says in words what the answers do, for the review.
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

/// Turns the answers into the exact resolutions the service requires.
///
/// # Errors
///
/// Returns a field correction for a missing or outdated answer, or the
/// failure to read a chosen replacement.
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
            return Err(ActionError::field(name, "Choose what should happen."));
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
                    ActionError::field(name, "That version no longer exists. Choose another.")
                })?;
            Resolution::MoveEndpoint(pb::MoveEndpointPinResolution {
                replacement_endpoint: Some(pb::PinResolutionTarget {
                    resource_kind: "endpoint".to_string(),
                    resource_stable_id: endpoint.clone(),
                    resource_generation: replacement.generation,
                    configuration_digest: replacement.content_digest,
                    // Both sides are the same endpoint, so the version that
                    // guards the source also guards the replacement.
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

/// Returns every live dependency recorded on any grant, without repeats.
pub(super) fn live(grants: &[pb::ConsumerScopeGrant]) -> Vec<pb::TopologyPinImpact> {
    let mut impacts: Vec<pb::TopologyPinImpact> = grants
        .iter()
        .flat_map(|grant| grant.live_pin_impacts.iter().cloned())
        .collect();
    impacts.sort_by(|left, right| left.pin_id.cmp(&right.pin_id));
    impacts.dedup_by(|left, right| left.pin_id == right.pin_id);
    impacts
}

/// Summarizes dependencies by kind, such as "3 URLs and 1 stored copy".
pub(super) fn summary(impacts: &[pb::TopologyPinImpact]) -> String {
    let count = |kinds: &[&str]| {
        impacts
            .iter()
            .filter(|impact| kinds.contains(&impact.target_kind.as_str()))
            .count()
    };
    let named = [
        (count(&["route"]), "URL", "URLs"),
        (count(&["endpoint", "listener"]), "endpoint", "endpoints"),
        (count(&["placement"]), "stored copy", "stored copies"),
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
        1 => parts.push("1 other thing".to_string()),
        others => parts.push(format!("{others} other things")),
    }

    match parts.as_slice() {
        [] => "Nothing".to_string(),
        [only] => only.clone(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

/// Renders a notice when a change has more dependencies than a form can hold.
pub(super) fn too_many(count: usize) -> Option<Html> {
    (count > LIMIT).then(|| {
        ui::note(
            Tone::Warn,
            "Too much depends on this",
            html! { p { "It has " (count) " live dependencies, and one change can move at most " (LIMIT) ". Move or turn off some of them first." } },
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
        assert!(message.contains("Switch it to another version"));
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
        assert_eq!(summary(&live), "2 URLs and 1 endpoint");
        assert_eq!(summary(&[]), "Nothing");
        assert_eq!(summary(&[impact("x", "job")]), "1 other thing");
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
        let release = Choice::new(RELEASE, "Turn it off");
        let alone = html(&[dependency(vec![release.clone()])]);
        assert!(!alone.contains("value=\"release\" selected"), "{alone}");
        let several = html(&[dependency(vec![Choice::new("route:x", "Use x"), release])]);
        assert!(!several.contains("value=\"release\" selected"), "{several}");
    }
}
