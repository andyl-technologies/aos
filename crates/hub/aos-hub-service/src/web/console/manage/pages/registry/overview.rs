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
    let addresses = addresses(cx, &registry).await?;
    let details = details::section(cx, &registry).await;

    let body = html! {
        @if registry.index_state == "failed" {
            (ui::note(Tone::Bad, "The latest publication couldn't be read", html! {
                p { (sentence(&registry.index_error)) }
                p { "Visitors still see the last version that worked. Publishing a corrected release fixes this." }
            }))
        } @else if never_published {
            (ui::note(Tone::Busy, "Nothing has been published yet", html! {
                p { "Create a token that can publish, then publish your first release from the command line or CI." }
                @if cx.allows("tokens.self") {
                    p { a href=(cx.action_href_with("token-create", &[("access", "publish")])) { "Create a publishing token" } }
                }
            }))
        }
        (ui::section("Status", "", ui::facts(&[
            ("Catalog", ui::status(if never_published { "awaiting first release" } else { &registry.index_state })),
            ("Last updated", ui::time(registry.indexed_at)),
            ("Published version", ui::hash(&registry.last_indexed_commit)),
            ("Belongs to", html! { a href=(format!("/-/org/{organization}")) { (organization) } }),
        ])))
        (addresses)
        @if !never_published { (explore(cx, &registry)) }
        (details)
        (ui::section_with("Visibility", "Who can find and download from this registry.",
            change("visibility", "Change visibility"), ui::facts(&[
                ("Visible to", html! { strong { (visibility_label(&registry.visibility)) } " " span.dim { (visibility_about(&registry.visibility)) } }),
            ])))
        (ui::section_with("Trusted signing keys", "Releases are accepted only when signed by one of these keys.",
            change("trust", "Edit keys"), html! {
                @if registry.trust_keys.is_empty() {
                    p.dim { "No keys are pinned." }
                } @else {
                    @for key in &registry.trust_keys { (ui::copyable(key)) }
                }
            }))
        (ui::section_with("Search engines and AI", "What automated visitors may read.",
            change("crawling", "Edit"), ui::facts(&[
                ("Crawling", html! { (crawl_label(&registry.crawl_policy)) }),
                ("llms.txt", html! { @if registry.llms_txt_body.trim().is_empty() { "Written automatically from the catalog" } @else { "Custom text" } " "
                    @if registry.visibility == "public" { a href=(format!("/{}/llms.txt", registry.slug)) { "View" } } }),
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

/// Shows the addresses machines can use, as currently confirmed by delivery.
async fn addresses(cx: &Cx, registry: &pb::Registry) -> Result<Html, PageError> {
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
    let settings = ui::button_secondary("Delivery settings", &cx.page_href("delivery"));
    Ok(ui::section_with(
        "Addresses",
        "Give these to the machines that install from this registry.",
        settings,
        html! {
            @if routes.is_empty() {
                p.dim { "No public address is set up yet, so only the Hub itself serves this registry." }
            }
            @for route in routes {
                (ui::copyable(&route.canonical_rendered_url))
                @let state = route.observation.as_ref().map_or("pending", |observed| observed.state.as_str());
                @if ui::Tone::of(state) != Tone::Good { p { (ui::status(state)) " This address may not work yet." } }
            }
        },
    ))
}

/// Links to what visitors can browse and what maintainers look after.
fn explore(cx: &Cx, registry: &pb::Registry) -> Html {
    let public = |page: &str| format!("/{}/-/{page}", registry.slug);
    let caches = registry.consumer_cache_stack.len();
    ui::section(
        "Contents",
        "",
        ui::facts(&[
            (
                "Browse",
                html! {
                    a href=(public("packages")) { "Packages" } ", "
                    a href=(public("releases")) { "Releases" } ", "
                    a href=(public("channels")) { "Channels" } ", "
                    a href=(public("images")) { "Images" } ", "
                    a href=(public("docs")) { "Documentation" }
                },
            ),
            (
                "Binary caches",
                html! {
                    a href=(cx.page_href("caches")) {
                        @match caches {
                            0 => { "None, machines build from source" }
                            1 => { "1 cache" }
                            _ => { (caches) " caches" }
                        }
                    }
                },
            ),
            (
                "Containers",
                html! { a href=(cx.page_href("containers")) { "Repositories and tags" } },
            ),
        ]),
    )
}

fn visibility_label(visibility: &str) -> &str {
    match visibility {
        "public" => "Everyone",
        "internal" => "Organization members",
        "private" => "People you choose",
        other => other,
    }
}

fn visibility_about(visibility: &str) -> &'static str {
    match visibility {
        "public" => "Anyone can browse and download, without signing in.",
        "internal" => "Every member of the organization can browse and download.",
        "private" => "Only people and tokens given access to this registry can see that it exists.",
        _ => "",
    }
}

fn crawl_label(policy: &str) -> &str {
    match policy {
        "allow_all" => "Allow everything",
        "allow_no_ai" => "Allow search engines, block AI crawlers",
        "deny_all" => "Block all crawlers",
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
        Ok(Form::new("Change visibility", cx.route.base_path.clone())
            .intro(format!(
                "Decide who can find and download from {}.",
                registry.slug
            ))
            .field(
                Field::cards("visibility", "Who can see this registry?", choices)
                    .value(registry.visibility)
                    .required(),
            ))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let registry = cx.registry().await?;
        let chosen = values.get("visibility");
        if chosen == registry.visibility {
            return Err(ActionError::field(
                "visibility",
                "This is already the current setting. Choose another to make a change.",
            ));
        }
        let response = plan_update(cx, &registry, key, &["visibility"], |request| {
            request.visibility = chosen.to_string();
        })
        .await?;

        let review = Review::planned(response, format!("change who can see {}.", registry.slug))?
            .changes([Change::update(
                "Visible to",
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
                .consequence("Content people have already downloaded can't be taken back if you change this later.")
        } else {
            review
                .consequence(visibility_about(chosen))
                .consequence("Machines that download without a token will stop receiving updates. Give them a token first.")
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
            Choice::new("allow_all", crawl_label("allow_all")).about(
                "Best for reach. Your packages can appear in search results and AI answers.",
            ),
            Choice::new("allow_no_ai", crawl_label("allow_no_ai"))
                .about("Appear in search results, but ask AI companies not to collect your pages."),
            Choice::new("deny_all", crawl_label("deny_all"))
                .about("Ask every automated visitor to stay away."),
        ];
        let custom = !registry.llms_txt_body.trim().is_empty();
        Ok(Form::new("Search engines and AI", cx.route.base_path.clone())
            .intro("These are requests that well-behaved crawlers follow. To enforce access, change the registry's visibility instead.")
            .submit("Save")
            .field(Field::cards("policy", "Which crawlers are welcome?", policies).value(registry.crawl_policy).required())
            .field(
                Field::switch("custom", "Write my own llms.txt")
                    .hint("Off: the Hub writes one from your catalog and keeps it current.")
                    .help("llms.txt is a short plain-text guide that tells language models what this registry contains.")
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
                "Automatic"
            } else {
                "Custom text"
            }
        };
        Ok(
            Review::planned(response, "change what automated visitors may read.")?.changes([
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
        Ok(Form::new("Edit trusted signing keys", cx.route.base_path.clone())
            .intro("The Hub accepts a release only when one of these keys signed it.")
            .field(
                Field::code("keys", "Public keys", 6)
                    .hint("One per line, as name:Ed25519:base64-public-key.")
                    .help("These are public keys, so they're safe to paste. When rotating, add the new key first, publish with it, and only then remove the old one.")
                    .placeholder("release-2026:Ed25519:…")
                    .value(registry.trust_keys.join("\n")),
            ))
    }

    async fn check(&self, _cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        let mut seen = std::collections::BTreeSet::new();
        for (index, line) in values.lines("keys").into_iter().enumerate() {
            let named = aos_registry_format::sshsig::trusted_key_ed25519(&line)
                .is_ok_and(|(name, _)| !name.is_empty());
            let message = if !named {
                format!(
                    "Key {} isn't in the form name:Ed25519:base64-public-key.",
                    index + 1
                )
            } else if !seen.insert(line) {
                format!("Key {} is listed twice.", index + 1)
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
            return Err(ActionError::field(
                "keys",
                "Nothing has changed yet. Add or remove a key to continue.",
            ));
        }
        let response = plan_update(cx, &registry, key, &["trust_keys"], |request| {
            request.trust_keys.clone_from(&desired);
        })
        .await?;

        let mut review = Review::planned(
            response,
            format!("change which keys {} trusts.", registry.slug),
        )?
        .confirm("Update keys");
        for key in &added {
            review = review.change(Change::add("Trust", key.as_str()));
        }
        for key in &removed {
            review = review.change(Change::remove("Stop trusting", key.as_str()));
        }
        if !removed.is_empty() {
            review = review
                .warning("releases signed only with a removed key will no longer be accepted");
        }
        if desired.is_empty() {
            review = review
                .warning("with no keys left, the Hub can't verify releases against a pinned key");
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
