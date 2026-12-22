//! Registry overview and the settings that decide who can use it.

use aos_hub_api as pb;
use maud::{Html, html};

use super::super::Page;
use super::details;
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::form::{Choice, Errors, Field, Form};
use crate::web::console::manage::problem::{ActionError, PageError, sentence};
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::values::Values;

/// Renders registry health and settings.
pub(super) async fn page(cx: &Cx) -> Result<Page, PageError> {
    let registry = cx.registry().await?;
    let can_configure = cx.allows("registry.configure");
    let change = |key: &str, label: &str| {
        html! { @if can_configure { (ui::button_secondary(label, &cx.action_href(key))) } }
    };
    let never_published = registry.last_indexed_commit.is_empty();
    let organization = cx.org_slug()?;
    let routes = routes(cx, &registry).await?;
    let details = details::section(cx, &registry).await;

    let body = html! {
        @if registry.index_state == "failed" {
            (ui::note(Tone::Bad, "Catalog index failed", html! {
                p { (sentence(&registry.index_error)) }
                p { "Serving last valid release. Publish a new release to recover." }
            }))
        } @else if never_published {
            (ui::note(Tone::Busy, "No releases published", html! {
                p { "Create a publishing token and publish via CLI or CI." }
                @if cx.allows("tokens.self") {
                    p { a href=(cx.action_href_with("token-create", &[("access", "publish")])) { "Create token" } }
                }
            }))
        }
        (ui::section("Status", ui::facts(&[
            ("Catalog", if never_published { ui::badge(Tone::Quiet, "Unreleased") } else { ui::status(&registry.index_state) }),
            ("Updated", ui::time(registry.indexed_at)),
            ("Commit", ui::hash(&registry.last_indexed_commit)),
            ("Organization", html! { a href=(format!("/-/org/{organization}")) { (organization) } }),
        ])))
        (routes)
        (details)
        (ui::section_with("Visibility",
            change("visibility", "Change visibility"), ui::facts(&[
                ("Visibility", html! { strong { (visibility_label(&registry.visibility)) } }),
            ])))
        (ui::section_with("Trusted signing keys",
            html! {
                (ui::button_secondary("Signing keys", &cx.page_href("signing")))
                " "
                (change("trust", "Edit keys"))
            }, html! {
                @if registry.trust_keys.is_empty() {
                    p.dim { "None" }
                } @else {
                    @for key in &registry.trust_keys { (ui::copyable(key)) }
                }
            }))
        (ui::section_with("Search engines & AI",
            change("crawling", "Edit"), ui::facts(&[
                ("Crawling", html! { (crawl_label(&registry.crawl_policy)) }),
                ("llms.txt", html! {
                    @if registry.llms_txt_body.trim().is_empty() { "Auto" } @else { "Custom" } " "
                    @if registry.visibility == "public" { a href=(format!("/{}/llms.txt", registry.slug)) { "View" } }
                }),
            ])))
    };

    let title = if registry.name.is_empty() {
        registry.slug.clone()
    } else {
        registry.name.clone()
    };
    Ok(Page::new(title, body)
        .lead(registry.description)
        .action(ui::button_secondary(
            "View registry",
            &format!("/{}", registry.slug),
        )))
}

/// Shows active delivery routes confirmed for this registry.
async fn routes(cx: &Cx, registry: &pb::Registry) -> Result<Html, PageError> {
    if !cx.allows("route.read") {
        return Ok(html! {});
    }
    let topology = cx
        .svc
        .get_surface_topology(
            cx.auth(),
            pb::GetSurfaceTopologyRequest {
                surface: Some(pb::SurfaceRef {
                    target: Some(pb::surface_ref::Target::RegistrySlug(registry.slug.clone())),
                }),
            },
        )
        .await?;
    let routes: Vec<_> = topology
        .routes
        .iter()
        .filter(|route| route.spec.as_ref().is_some_and(|spec| spec.enabled))
        .filter(|route| !route.canonical_rendered_url.is_empty())
        .collect();
    let settings = ui::button_secondary("Delivery", &cx.page_href("delivery"));
    Ok(ui::section_with(
        "Routes",
        settings,
        html! {
            @if routes.is_empty() {
                p.dim { "No external routes configured. Served directly by Hub." }
            }
            @for route in routes {
                (ui::copyable(&route.canonical_rendered_url))
                @let state = route.observation.as_ref().map_or("pending", |observed| observed.state.as_str());
                @if ui::Tone::of(state) != Tone::Good { p { (ui::status(state)) } }
            }
        },
    ))
}

fn visibility_label(visibility: &str) -> &str {
    match visibility {
        "public" => "Public",
        "internal" => "Organization",
        "private" => "Private",
        other => other,
    }
}

fn visibility_about(visibility: &str) -> &'static str {
    match visibility {
        "public" => "Anyone can browse and download without signing in.",
        "internal" => "Organization members can browse and download.",
        "private" => "Restricted to explicitly granted members and tokens.",
        _ => "",
    }
}

fn crawl_label(policy: &str) -> &str {
    match policy {
        "allow_all" => "Allow all",
        "allow_no_ai" => "Block AI",
        "deny_all" => "Deny all",
        other => other,
    }
}

/// Plans one or more fields of the registry update.
///
/// Only the named fields are sent, so concurrent edits to others survive.
async fn plan_update(
    cx: &Cx,
    registry: &pb::Registry,
    key: &str,
    mask: &[&str],
    edit: impl FnOnce(&mut pb::PlanUpdateRegistryRequest),
) -> Result<pb::TopologyPlanResponse, RpcError> {
    let mut request = pb::PlanUpdateRegistryRequest {
        slug: registry.slug.clone(),
        update_mask: mask.iter().map(ToString::to_string).collect(),
        expected_resource_version: registry.resource_version.clone(),
        idempotency_key: key.to_string(),
        ..Default::default()
    };
    edit(&mut request);
    cx.svc.plan_update_registry(cx.auth(), request).await
}

async fn apply_update(cx: &Cx, confirmed: &Confirmed, message: &str) -> Result<Receipt, RpcError> {
    cx.svc
        .apply_update_registry(cx.auth(), confirm!(confirmed, ApplyRegistryMutationRequest))
        .await?;
    Ok(Receipt::done(message, cx.route.base_path.clone()))
}

/// Changes who can see the registry.
pub(super) struct ChangeVisibility;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for ChangeVisibility {
    fn meta(&self) -> Meta {
        Meta {
            key: "visibility",
            permission: "registry.configure",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        let registry = cx.registry().await?;
        let choices = ["private", "internal", "public"]
            .map(|value| Choice::new(value, visibility_label(value)).about(visibility_about(value)))
            .to_vec();
        Ok(
            Form::new("Change visibility", cx.route.base_path.clone()).field(
                Field::cards("visibility", "Visibility", choices)
                    .value(registry.visibility)
                    .required(),
            ),
        )
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let registry = cx.registry().await?;
        let chosen = values.get("visibility");
        if chosen == registry.visibility {
            return Err(ActionError::field(
                "visibility",
                "Already set to this visibility. Choose another option.",
            ));
        }
        let response = plan_update(cx, &registry, key, &["visibility"], |request| {
            request.visibility = chosen.to_string();
        })
        .await?;

        let review = Review::planned(response, format!("change visibility of {}.", registry.slug))?
            .changes([Change::update(
                "Visibility",
                visibility_label(&registry.visibility),
                visibility_label(chosen),
            )])
            .confirm("Change visibility");
        let rank = |visibility: &str| match visibility {
            "public" => 2,
            "internal" => 1,
            _ => 0,
        };
        Ok(if rank(chosen) > rank(&registry.visibility) {
            review
                .consequence(visibility_about(chosen))
                .consequence("Public releases cannot be recalled once downloaded.")
        } else {
            review
                .consequence(visibility_about(chosen))
                .consequence("Unauthenticated clients lose access. Issue tokens first.")
        })
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        apply_update(cx, confirmed, "Visibility changed").await
    }
}

/// Changes crawler policy and the summary served to language models.
pub(super) struct ChangeCrawling;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for ChangeCrawling {
    fn meta(&self) -> Meta {
        Meta {
            key: "crawling",
            permission: "registry.configure",
            risk: Risk::Quick,
        }
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        let registry = cx.registry().await?;
        let policies = vec![
            Choice::new("allow_all", crawl_label("allow_all"))
                .about("Permit search engines and AI crawlers."),
            Choice::new("allow_no_ai", crawl_label("allow_no_ai"))
                .about("Permit search engines; disallow AI crawlers."),
            Choice::new("deny_all", crawl_label("deny_all"))
                .about("Disallow all automated crawlers."),
        ];
        let custom = !registry.llms_txt_body.trim().is_empty();
        Ok(Form::new("Search engines & AI", cx.route.base_path.clone())
            .submit("Save")
            .field(
                Field::cards("policy", "Crawler policy", policies)
                    .hint("Advisory only (robots.txt). To restrict access, change Visibility.")
                    .value(registry.crawl_policy)
                    .required(),
            )
            .field(
                Field::switch("custom", "Custom llms.txt")
                    .hint("Off generates from catalog automatically.")
                    .on(custom),
            )
            .field(
                Field::code("llms", "llms.txt", 12)
                    .value(registry.llms_txt_body)
                    .required()
                    .when("custom", &["on"]),
            ))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let registry = cx.registry().await?;
        let policy = values.get("policy");
        let body = if values.flag("custom") {
            values.raw("llms")
        } else {
            ""
        };
        let response = plan_update(
            cx,
            &registry,
            key,
            &["crawl_policy", "llms_txt_body"],
            |request| {
                request.crawl_policy = policy.to_string();
                request.llms_txt_body = body.to_string();
            },
        )
        .await?;
        let text = |body: &str| {
            if body.trim().is_empty() {
                "Auto"
            } else {
                "Custom"
            }
        };
        Ok(
            Review::planned(response, "update crawler policy and llms.txt.")?.changes([
                Change::update(
                    "Crawling",
                    crawl_label(&registry.crawl_policy),
                    crawl_label(policy),
                ),
                Change::update("llms.txt", text(&registry.llms_txt_body), text(body)),
            ]),
        )
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        apply_update(cx, confirmed, "Crawler settings saved").await
    }
}

/// Changes the pinned trust anchors.
pub(super) struct ChangeTrust;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for ChangeTrust {
    fn meta(&self) -> Meta {
        Meta {
            key: "trust",
            permission: "registry.configure",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        let registry = cx.registry().await?;
        Ok(
            Form::new("Edit trusted keys", cx.route.base_path.clone()).field(
                Field::code("keys", "Trusted keys", 6)
                    .hint("Rotation order: add new key, publish with it, then remove old key.")
                    .placeholder("name:Ed25519:base64-public-key")
                    .value(registry.trust_keys.join("\n")),
            ),
        )
    }

    async fn check(&self, _cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        let mut seen = std::collections::BTreeSet::new();
        for (index, line) in values.lines("keys").into_iter().enumerate() {
            let named = aos_registry_format::sshsig::trusted_key_ed25519(&line)
                .is_ok_and(|(name, _)| !name.is_empty());
            let message = if !named {
                format!("Line {}: expected <name>:Ed25519:<base64>.", index + 1)
            } else if !seen.insert(line) {
                format!("Line {}: duplicate key.", index + 1)
            } else {
                continue;
            };
            return Ok(Errors::from([("keys".to_string(), message)]));
        }
        Ok(Errors::new())
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let registry = cx.registry().await?;
        let desired = values.lines("keys");
        let added: Vec<_> = desired
            .iter()
            .filter(|key| !registry.trust_keys.contains(key))
            .cloned()
            .collect();
        let removed: Vec<_> = registry
            .trust_keys
            .iter()
            .filter(|key| !desired.contains(key))
            .cloned()
            .collect();
        if added.is_empty() && removed.is_empty() {
            return Err(ActionError::field("keys", "No keys added or removed."));
        }
        let response = plan_update(cx, &registry, key, &["trust_keys"], |request| {
            request.trust_keys.clone_from(&desired);
        })
        .await?;

        let mut review = Review::planned(
            response,
            format!("update trusted signing keys for {}.", registry.slug),
        )?
        .confirm("Update keys");
        for key in &added {
            review = review.change(Change::add("Add key", key.as_str()));
        }
        for key in &removed {
            review = review.change(Change::remove("Remove key", key.as_str()));
        }
        if !removed.is_empty() {
            review = review.warning("Releases signed only by removed keys will be rejected.");
        }
        if desired.is_empty() {
            review =
                review.warning("No pinned keys remain; release signature verification disabled.");
        }
        Ok(review)
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        apply_update(cx, confirmed, "Trusted keys updated").await
    }
}
