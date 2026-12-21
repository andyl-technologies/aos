//! Which binary caches this registry tells machines to use, and in what order.

use aos_hub_api as pb;
use aos_hub_api::consumer_cache_stack_entry::Source;
use maud::{Html, html};

use super::super::Page;
use super::draft;
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::{Cx, PAGE_SIZE, collect};
use crate::web::console::manage::form::{Choice, Errors, Field, Form, Step};
use crate::web::console::manage::problem::{ActionError, PageError, sentence};
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::values::Values;
use crate::web::console::manage::viz::{self, Stop};

/// Position value that puts an entry after every other one.
const LAST: &str = "last";

/// Caches drawn before the diagram would become too small to read.
const DRAWN_CACHES: usize = 5;

/// Shows the lookup order and how each cache is kept supplied.
pub(super) async fn page(cx: &Cx) -> Result<Page, PageError> {
    let stack = load_stack(cx).await?;
    let validation = cx
        .svc
        .validate_consumer_cache_stack(
            cx.auth(),
            pb::GetConsumerCacheStackRequest {
                registry_id: cx.registry_slug()?.to_string(),
            },
        )
        .await?;
    let integrations = cx
        .svc
        .list_registry_cache_integrations(
            cx.auth(),
            pb::ListRegistryCacheIntegrationsRequest {
                registry_id: cx.registry_slug()?.to_string(),
                page_size: PAGE_SIZE,
                page_token: cx.query.get("page").to_string(),
            },
        )
        .await?;
    let can_configure = cx.allows("registry.configure");
    let published = !stack.indexed_commit.is_empty();
    let add = ui::button("Add cache", &cx.action_href("lookup-add"));

    let next = (!integrations.next_page_token.is_empty())
        .then(|| cx.here_with(&[("page", &integrations.next_page_token)]));
    let first = cx.query.contains("page").then(|| cx.here_with(&[]));

    let body = html! {
        @if !validation.valid {
            (ui::note(Tone::Bad, "Some entries can't be used", html! {
                p { "Machines may fail to download until these are fixed." }
                ul { @for error in &validation.errors { li { (sentence(error)) } } }
            }))
        }
        (ui::section("Lookup order", "When a machine needs a package, it asks these caches from first to last and downloads from the first one that has it.", html! {
            @if stack.entries.is_empty() {
                (ui::empty(
                    "No caches yet",
                    if published {
                        "Without a cache, machines build every package from source, which can take hours. Add one to let them download ready-made builds."
                    } else {
                        "You can add caches after the first release is published, because the list is part of the registry's signed configuration."
                    },
                    (can_configure && published).then(|| add.clone()),
                ))
            } @else {
                (diagram(&stack.entries))
                (entry_table(cx, &stack.entries, can_configure))
            }
        }))
        (ui::section("How caches are supplied", "What each Hub cache keeps and receives from this registry. Change these in the cache's own settings.", html! {
            (integration_table(&integrations.integrations))
            (ui::pager(first.as_deref(), next.as_deref()))
        }))
    };
    Ok(Page::new("Binary caches", body)
        .lead("Binary caches hold ready-made builds, so machines download packages instead of compiling them.")
        .action_if(can_configure && published && !stack.entries.is_empty(), add))
}

fn diagram(entries: &[pb::ConsumerCacheStackEntry]) -> Html {
    let mut stops = vec![Stop::new("Start", "A machine", Tone::Quiet)];
    stops.extend(
        entries
            .iter()
            .take(DRAWN_CACHES)
            .enumerate()
            .map(|(index, entry)| {
                Stop::new(
                    format!("Asks {}", ordinal(index)),
                    entry_name(entry),
                    Tone::Good,
                )
            }),
    );
    if entries.len() > DRAWN_CACHES {
        let hidden = entries.len() - DRAWN_CACHES;
        stops.push(Stop::new("Then", format!("{hidden} more"), Tone::Quiet));
    }
    stops.push(Stop::new("Otherwise", "Builds from source", Tone::Quiet));
    viz::path("Where a machine looks for a package", &stops)
}

fn entry_table(cx: &Cx, entries: &[pb::ConsumerCacheStackEntry], can_configure: bool) -> Html {
    let rows: Vec<_> = entries
        .iter()
        .enumerate()
        .map(|(index, entry)| {
            let id = [("entry", entry.entry_id.as_str())];
            let name = entry_name(entry);
            vec![
                html! { (ordinal(index)) },
                html! {
                    @match &entry.source {
                        Some(Source::BinaryCacheId(slug)) => {
                            a href=(cache_href(slug)) { (name) }
                            small { "Cache on this Hub" }
                        }
                        _ => { (name) small { "External cache" } }
                    }
                },
                html! {
                    @let partners = mirror_partners(entries, entry);
                    @if partners.is_empty() { span.dim { "–" } } @else { (partners.join(", ")) }
                },
                html! {
                    @if can_configure {
                        @if entries.len() > 1 { a href=(cx.action_href_with("lookup-move", &id)) { "Move" span.sr-only { " " (name) } } " " }
                        a href=(cx.action_href_with("lookup-remove", &id)) { "Remove" span.sr-only { " " (name) } }
                    }
                },
            ]
        })
        .collect();
    ui::table(
        "Caches in lookup order",
        &["Order", "Cache", "Copy of", "Actions"],
        &rows,
        html! {},
    )
}

fn integration_table(integrations: &[pb::CacheIntegration]) -> Html {
    let rows: Vec<_> = integrations
        .iter()
        .map(|integration| {
            vec![
                html! { a href=(cache_href(&integration.cache_id)) { (integration.cache_id) } },
                html! { (retention_summary(integration.retention.as_ref())) },
                html! { (population_summary(integration.population.as_ref())) },
                html! {
                    a href=(format!("{}/retention", cache_href(&integration.cache_id))) { "Retention" } " "
                    a href=(format!("{}/delivery", cache_href(&integration.cache_id))) { "Delivery" }
                },
            ]
        })
        .collect();
    ui::table(
        "Caches supplied by this registry",
        &["Cache", "Keeps", "Filled", "Settings"],
        &rows,
        ui::empty(
            "No cache on this Hub is connected",
            "A connected cache can keep what your releases need and fill itself when you publish. Open the cache and choose Registries to connect it.",
            Some(ui::button_secondary("Browse caches", "/-/caches")),
        ),
    )
}

fn retention_summary(subscription: Option<&pb::RetentionSubscription>) -> Html {
    let Some(subscription) = subscription else {
        return html! { "Nothing in particular" small { "Objects can be cleaned up even if a release needs them." } };
    };
    let rules = subscription
        .desired
        .as_ref()
        .and_then(|desired| desired.selector.as_ref())
        .map(retention_rules)
        .unwrap_or_default();
    html! {
        @if rules.is_empty() { "Set up" } @else { (rules.join(", ")) }
        small {
            @if subscription.refresh_state.is_empty() { "Not refreshed yet" } @else { (ui::humanize(&subscription.refresh_state)) }
        }
    }
}

fn retention_rules(selector: &pb::RetentionSelector) -> Vec<String> {
    let mut rules = Vec::new();
    if selector.current_catalog {
        rules.push("the current catalog".to_string());
    }
    if let Some(channels) = &selector.channel_targets {
        if channels.all {
            rules.push("every channel".to_string());
        } else if !channels.names.is_empty() {
            rules.push(format!("channels {}", channels.names.join(", ")));
        }
    }
    if let Some(recent) = &selector.recent_releases {
        rules.push(if recent.count == 1 {
            "the latest release".to_string()
        } else {
            format!("the latest {} releases", recent.count)
        });
    }
    if !selector.release_tags.is_empty() {
        rules.push(format!("releases {}", selector.release_tags.join(", ")));
    }
    rules
}

fn population_summary(target: Option<&pb::PopulationTarget>) -> Html {
    let Some(target) = target else {
        return html! { "By hand" small { "Someone pushes builds to it." } };
    };
    let required = target
        .desired
        .as_ref()
        .is_some_and(|desired| desired.required);
    html! {
        (ui::status(&target.state))
        small { @if required { "Releases wait until it's filled" } @else { "Releases don't wait for it" } }
    }
}

fn cache_href(slug: &str) -> String {
    slug.split_once('/')
        .map_or_else(String::new, |(organization, name)| {
            format!("/-/org/{organization}/caches/{name}")
        })
}

fn ordinal(index: usize) -> String {
    match index {
        0 => "first".to_string(),
        1 => "second".to_string(),
        2 => "third".to_string(),
        _ => format!("number {}", index + 1),
    }
}

fn entry_name(entry: &pb::ConsumerCacheStackEntry) -> String {
    match &entry.source {
        Some(Source::BinaryCacheId(slug)) => slug.clone(),
        Some(Source::External(external)) => external
            .url
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .trim_end_matches('/')
            .to_string(),
        None => "Unknown cache".to_string(),
    }
}

/// Names the other entries declared to hold the same content.
fn mirror_partners(
    entries: &[pb::ConsumerCacheStackEntry],
    entry: &pb::ConsumerCacheStackEntry,
) -> Vec<String> {
    entries
        .iter()
        .filter(|other| {
            !entry.mirror_group_id.is_empty()
                && other.mirror_group_id == entry.mirror_group_id
                && other.entry_id != entry.entry_id
        })
        .map(entry_name)
        .collect()
}

async fn load_stack(cx: &Cx) -> Result<pb::ConsumerCacheStack, PageError> {
    let response = cx
        .svc
        .get_consumer_cache_stack(
            cx.auth(),
            pb::GetConsumerCacheStackRequest {
                registry_id: cx.registry_slug()?.to_string(),
            },
        )
        .await?;
    Ok(response.stack.unwrap_or_default())
}

/// Finds the entry an action was opened for.
fn find_entry<'a>(
    stack: &'a pb::ConsumerCacheStack,
    values: &Values,
) -> Result<&'a pb::ConsumerCacheStackEntry, PageError> {
    stack
        .entries
        .iter()
        .find(|entry| entry.entry_id == values.get("entry"))
        .ok_or(PageError::NotFound)
}

fn position_choices(stack: &pb::ConsumerCacheStack, moving: &str) -> Vec<Choice> {
    let mut choices: Vec<_> = stack
        .entries
        .iter()
        .enumerate()
        .filter(|(_, entry)| entry.entry_id != moving)
        .map(|(index, entry)| {
            let label = if index == 0 {
                format!("First, before {}", entry_name(entry))
            } else {
                format!("Before {}", entry_name(entry))
            };
            Choice::new(entry.entry_id.clone(), label)
        })
        .collect();
    choices.push(Choice::new(LAST, "Last, after every other cache"));
    choices
}

fn copy_field(stack: &pb::ConsumerCacheStack, excluded: &str) -> Field {
    let mut choices = vec![Choice::new("", "No, it has its own content")];
    choices.extend(
        stack
            .entries
            .iter()
            .filter(|entry| entry.entry_id != excluded)
            .map(|entry| {
                Choice::new(
                    entry.entry_id.clone(),
                    format!("Yes, a copy of {}", entry_name(entry)),
                )
            }),
    );
    Field::select("copy", "Is it a copy of another cache in the list?", choices)
        .help("Marking copies lets machines treat them as interchangeable: if one is unreachable, they try the other instead of giving up on that content.")
}

/// Orders the names as they'll be after inserting `moved` at the position.
fn order_after(
    entries: &[pb::ConsumerCacheStackEntry],
    moved: &str,
    moved_name: &str,
    before: &str,
) -> Vec<String> {
    let mut names = Vec::with_capacity(entries.len() + 1);
    for entry in entries.iter().filter(|entry| entry.entry_id != moved) {
        if entry.entry_id == before {
            names.push(moved_name.to_string());
        }
        names.push(entry_name(entry));
    }
    if before.is_empty() {
        names.push(moved_name.to_string());
    }
    names
}

fn numbered(names: &[String]) -> String {
    names
        .iter()
        .enumerate()
        .map(|(index, name)| format!("{}. {name}", index + 1))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Returns the service's insertion point: empty means last.
fn insertion_point(values: &Values) -> String {
    match values.get("position") {
        LAST => String::new(),
        entry => entry.to_string(),
    }
}

async fn plan_change(
    cx: &Cx,
    stack: &pb::ConsumerCacheStack,
    change: pb::ConsumerCacheChange,
    key: &str,
    summary: String,
) -> Result<Review, ActionError> {
    let response = cx
        .svc
        .plan_create_consumer_cache_changeset(
            cx.auth(),
            pb::PlanCreateConsumerCacheChangesetRequest {
                registry_id: cx.registry_slug()?.to_string(),
                change: Some(change),
                expected_resource_version: stack.resource_version.clone(),
                idempotency_key: key.to_string(),
            },
        )
        .await?;
    let mut review = Review::planned(response, summary)?.confirm("Save draft");
    // The service's only warning repeats the draft consequence in jargon.
    review.warnings.clear();
    Ok(review.consequence(draft::DRAFT_CONSEQUENCE))
}

async fn apply_change(cx: &Cx, confirmed: &Confirmed) -> Result<Receipt, RpcError> {
    let response = cx
        .svc
        .create_consumer_cache_changeset(cx.auth(), confirm!(confirmed, ApplyTopologyPlanRequest))
        .await?;
    Ok(draft::receipt(
        cx,
        &response.change_id,
        cx.page_href("caches"),
    ))
}

/// Adds a cache to the lookup order.
pub(super) struct AddCache;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for AddCache {
    fn meta(&self) -> Meta {
        Meta {
            key: "lookup-add",
            permission: "registry.configure",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        let stack = load_stack(cx).await?;
        let caches = available_caches(cx, &stack).await?;
        let has_caches = !caches.is_empty();
        let kinds = vec![
            Choice::new("hub", "A cache on this Hub").about(
                "Best when you publish your own builds. The Hub knows its address and signing key.",
            ),
            Choice::new("external", "A cache somewhere else")
                .about("Any Nix-compatible cache with a public address, such as cache.nixos.org."),
        ];
        let organization = cx.org_slug()?;

        let mut place = Step::new("Order")
            .about("Put the cache most likely to have what machines need first. Every miss adds a round trip.")
            .field(
                Field::select("position", "Where should machines ask it?", position_choices(&stack, ""))
                    .value(LAST)
                    .required(),
            );
        if !stack.entries.is_empty() {
            place = place.field(copy_field(&stack, ""));
        }
        Ok(Form::new("Add a cache", cx.page_href("caches"))
            .intro("Machines that use this registry will also look for packages here.")
            .step(
                Step::new("Cache")
                    .field(
                        Field::cards("kind", "Where is the cache?", kinds)
                            .value(if has_caches { "hub" } else { "external" })
                            .required(),
                    )
                    .field(
                        Field::select("cache", "Cache", caches)
                            .hint("Caches you can see that aren't in the list yet.")
                            .required()
                            .when("kind", &["hub"]),
                    )
                    .field(
                        Field::text("url", "Address")
                            .hint("The same address you'd put in the extra-substituters setting of Nix.")
                            .placeholder("https://cache.example.com")
                            .required()
                            .when("kind", &["external"]),
                    )
                    .aside(html! {
                        p.dim { "Need a new one? " a href=(format!("/-/org/{organization}/caches/new")) { "Create a cache" } " first, then come back." }
                    }),
            )
            .step(place))
    }

    async fn check(&self, cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        let mut errors = Errors::new();
        if values.get("kind") == "external" && !values.get("url").is_empty() {
            let stack = load_stack(cx).await?;
            if let Err(message) = external_address(values.get("url"), &stack.entries) {
                errors.insert("url".to_string(), message);
            }
        }
        Ok(errors)
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let stack = load_stack(cx).await?;
        let source = if values.get("kind") == "hub" {
            Source::BinaryCacheId(values.get("cache").to_string())
        } else {
            let url = external_address(values.get("url"), &stack.entries)
                .map_err(|message| ActionError::field("url", message))?;
            Source::External(pb::ExternalConsumerCache { url })
        };
        let entry = pb::ConsumerCacheStackEntry {
            entry_id: format!("cache-{}", uuid::Uuid::new_v4().simple()),
            source: Some(source),
            priority: 0,
            mirror_group_id: String::new(),
        };
        let name = entry_name(&entry);
        let before = insertion_point(values);
        let after = order_after(&stack.entries, &entry.entry_id, &name, &before);
        let current: Vec<_> = stack.entries.iter().map(entry_name).collect();

        let change = pb::ConsumerCacheChange {
            operation: "add".to_string(),
            entry_id: entry.entry_id.clone(),
            desired: Some(entry),
            before_entry_id: before,
            mirror_with_entry_id: values.get("copy").to_string(),
        };
        let review = plan_change(
            cx,
            &stack,
            change,
            key,
            format!("add {name} to the lookup order."),
        )
        .await
        .map_err(explain_unready_cache)?;
        Ok(review.changes([Change::update(
            "Lookup order",
            numbered(&current),
            numbered(&after),
        )])
        .consequence("Machines trust a cache only if they already have its public signing key. Share the key with the people who run them."))
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        apply_change(cx, confirmed).await
    }
}

/// Points at the field whose cache has no address machines could use.
fn explain_unready_cache(error: ActionError) -> ActionError {
    match error {
        ActionError::Page(PageError::Rpc(RpcError::FailedPrecondition(message)))
            if message.contains("route is not ready") =>
        {
            ActionError::field(
                "cache",
                "This cache has no working download address yet. Open its Delivery page and finish the setup there first.",
            )
        }
        other => other,
    }
}

async fn available_caches(
    cx: &Cx,
    stack: &pb::ConsumerCacheStack,
) -> Result<Vec<Choice>, PageError> {
    let caches = collect(|page_token| async move {
        cx.svc
            .list_binary_caches(
                cx.auth(),
                pb::ListBinaryCachesRequest {
                    owner_scope_key: String::new(),
                    page_size: PAGE_SIZE,
                    page_token,
                },
            )
            .await
            .map(|page| (page.caches, page.next_page_token))
    })
    .await?;
    let listed = |slug: &str| {
        stack
            .entries
            .iter()
            .any(|entry| matches!(&entry.source, Some(Source::BinaryCacheId(id)) if id == slug))
    };
    Ok(caches
        .into_iter()
        .filter(|cache| !listed(&cache.slug))
        .map(|cache| {
            let label = if cache.name.is_empty() || cache.name == cache.slug {
                cache.slug.clone()
            } else {
                format!("{} ({})", cache.name, cache.slug)
            };
            Choice::new(cache.slug, label)
        })
        .collect())
}

/// Normalizes an external cache address, or explains what is wrong with it.
fn external_address(
    value: &str,
    entries: &[pb::ConsumerCacheStackEntry],
) -> Result<String, String> {
    let url = url::Url::parse(value.trim())
        .ok()
        .filter(|url| matches!(url.scheme(), "http" | "https") && url.host_str().is_some())
        .ok_or("Enter a full address that starts with https://.")?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(
            "Remove the user name and password. The address is public, so everyone would see them."
                .to_string(),
        );
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err("Leave off everything from the ? or # onward.".to_string());
    }

    if aos_hub_model::url_guard::is_safe_remote_url(url.as_str()).is_err() {
        return Err(
            "Use an address on the public internet, not one inside a private network.".into(),
        );
    }

    let address = url.as_str().trim_end_matches('/').to_string();
    let listed = entries.iter().any(|entry| {
        matches!(&entry.source, Some(Source::External(external)) if external.url.trim_end_matches('/') == address)
    });
    if listed {
        return Err("This address is already in the list. Move the existing entry instead.".into());
    }
    Ok(address)
}

/// Moves a cache within the lookup order.
pub(super) struct MoveCache;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for MoveCache {
    fn meta(&self) -> Meta {
        Meta {
            key: "lookup-move",
            permission: "registry.configure",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let stack = load_stack(cx).await?;
        let entry = find_entry(&stack, values)?;
        let partner = stack
            .entries
            .iter()
            .find(|other| {
                !entry.mirror_group_id.is_empty()
                    && other.mirror_group_id == entry.mirror_group_id
                    && other.entry_id != entry.entry_id
            })
            .map_or("", |other| other.entry_id.as_str());
        let following = stack
            .entries
            .iter()
            .skip_while(|other| other.entry_id != entry.entry_id)
            .nth(1)
            .map_or(LAST, |other| other.entry_id.as_str());
        Ok(Form::new(
            format!("Move {}", entry_name(entry)),
            cx.page_href("caches"),
        )
        .intro("Machines ask caches from first to last.")
        .field(Field::hidden("entry", entry.entry_id.clone()))
        .field(
            Field::select(
                "position",
                "Where should machines ask it?",
                position_choices(&stack, &entry.entry_id),
            )
            .value(following)
            .required(),
        )
        .field(copy_field(&stack, &entry.entry_id).value(partner)))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let stack = load_stack(cx).await?;
        let entry = find_entry(&stack, values)?;
        let name = entry_name(entry);
        let before = insertion_point(values);
        let current: Vec<_> = stack.entries.iter().map(entry_name).collect();
        let after = order_after(&stack.entries, &entry.entry_id, &name, &before);
        let copy = values.get("copy");
        let copied = stack
            .entries
            .iter()
            .find(|other| other.entry_id == copy)
            .map_or_else(|| "Nothing".to_string(), entry_name);
        let partners = mirror_partners(&stack.entries, entry);
        if copy.is_empty() && !partners.is_empty() {
            return Err(ActionError::field(
                "copy",
                format!(
                    "It's already marked as a copy of {}. To undo that, remove it from the list and add it again.",
                    partners.join(", ")
                ),
            ));
        }
        let same_copy = copy.is_empty() || partners.contains(&copied);
        if current == after && same_copy {
            return Err(ActionError::field(
                "position",
                "It's already there. Choose another position to make a change.",
            ));
        }

        let change = pb::ConsumerCacheChange {
            operation: "move".to_string(),
            entry_id: entry.entry_id.clone(),
            desired: None,
            before_entry_id: before,
            mirror_with_entry_id: copy.to_string(),
        };
        Ok(plan_change(
            cx,
            &stack,
            change,
            key,
            format!("move {name} in the lookup order."),
        )
        .await?
        .changes([
            Change::update("Lookup order", numbered(&current), numbered(&after)),
            if same_copy {
                None
            } else {
                Change::update("Copy of", partners.join(", "), copied)
            },
        ]))
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        apply_change(cx, confirmed).await
    }
}

/// Removes a cache from the lookup order.
pub(super) struct RemoveCache;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for RemoveCache {
    fn meta(&self) -> Meta {
        Meta {
            key: "lookup-remove",
            permission: "registry.configure",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let stack = load_stack(cx).await?;
        let entry = find_entry(&stack, values)?;
        Ok(Form::new(
            format!("Remove {} from the list", entry_name(entry)),
            cx.page_href("caches"),
        )
        .intro("The cache itself and everything in it stay as they are.")
        .field(Field::hidden("entry", entry.entry_id.clone())))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let stack = load_stack(cx).await?;
        let entry = find_entry(&stack, values)?;
        let name = entry_name(entry);
        let current: Vec<_> = stack.entries.iter().map(entry_name).collect();
        let after: Vec<_> = stack
            .entries
            .iter()
            .filter(|other| other.entry_id != entry.entry_id)
            .map(entry_name)
            .collect();
        let change = pb::ConsumerCacheChange {
            operation: "remove".to_string(),
            entry_id: entry.entry_id.clone(),
            ..Default::default()
        };
        let review = plan_change(
            cx,
            &stack,
            change,
            key,
            format!("stop sending machines to {name}."),
        )
        .await?
        .changes([Change::update(
            "Lookup order",
            numbered(&current),
            numbered(&after),
        )]);
        Ok(if after.is_empty() {
            review
                .warning("this is the last cache, so machines will build every package from source")
        } else {
            review.consequence("Packages that only this cache holds will be built from source.")
        })
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        apply_change(cx, confirmed).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn external(id: &str) -> pb::ConsumerCacheStackEntry {
        pb::ConsumerCacheStackEntry {
            entry_id: id.to_string(),
            source: Some(Source::External(pb::ExternalConsumerCache {
                url: format!("https://{id}.example"),
            })),
            ..Default::default()
        }
    }

    #[test]
    fn the_previewed_order_matches_where_the_entry_is_inserted() {
        let entries = [external("a"), external("b"), external("c")];

        assert_eq!(
            order_after(&entries, "c", "c.example", "a"),
            ["c.example", "a.example", "b.example"]
        );
        assert_eq!(
            order_after(&entries, "a", "a.example", ""),
            ["b.example", "c.example", "a.example"]
        );
        assert_eq!(
            order_after(&entries, "new", "new.example", "b"),
            ["a.example", "new.example", "b.example", "c.example"]
        );
    }

    #[test]
    fn external_addresses_are_normalized_and_never_carry_secrets() {
        let entries = [external("a")];

        assert_eq!(
            external_address("https://cache.example/", &entries).as_deref(),
            Ok("https://cache.example")
        );
        for rejected in [
            "cache.example",
            "ftp://cache.example",
            "https://user:secret@cache.example",
            "https://cache.example?token=1",
            "https://a.example/",
        ] {
            assert!(external_address(rejected, &entries).is_err(), "{rejected}");
        }
    }
}
