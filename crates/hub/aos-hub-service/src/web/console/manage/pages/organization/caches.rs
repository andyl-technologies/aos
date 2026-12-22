//! Binary caches of an organization, and guided creation of one.

use aos_hub_api as pb;
use maud::html;

use super::super::Page;
use super::registries::name_conflict;
use super::shared::{self, segment_problem, visibility_field, visibility_label};
use super::storage;
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::form::{Choice, Errors, Field, Form, Rule};
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::values::Values;

/// Priority of cache.nixos.org, which new caches match.
const DEFAULT_PRIORITY: i64 = 40;

const COMPRESSIONS: &[(&str, &str, &str)] = &[
    (
        "zstd",
        "Zstandard (recommended)",
        "Fast compression and decompression.",
    ),
    ("xz", "xz", "Smaller downloads; slower compression."),
    ("none", "None", "Uncompressed; for fast local networks."),
];

fn compression_label(value: &str) -> &str {
    COMPRESSIONS
        .iter()
        .find(|(key, ..)| *key == value)
        .map_or(value, |(_, label, _)| label)
}

/// Builds the rows that describe caches, shared with the global inventory.
pub(in super::super) fn rows(caches: &[pb::BinaryCache]) -> Vec<Vec<maud::Html>> {
    caches
        .iter()
        .map(|cache| {
            vec![
                html! {
                    a href=(shared::cache_href(&cache.slug, "overview")) { (cache.name) }
                    small { code { (cache.slug) } }
                },
                html! { (visibility_label(&cache.visibility)) },
                html! {
                    (aos_core::fmt::format_bytes_iec(cache.used_bytes))
                    small { (shared::counted(usize::try_from(cache.object_count).unwrap_or(usize::MAX), "object", "objects")) }
                },
                html! {
                    @if cache.placement_count == 0 { (ui::badge(Tone::Warn, "Needs storage")) }
                    @else if !cache.signed { (ui::badge(Tone::Warn, "Unsigned")) }
                    @else { (ui::badge(Tone::Good, "Ready")) }
                },
                html! { (ui::time(cache.updated_at.max(cache.created_at))) },
            ]
        })
        .collect()
}

/// Column headings matching [`rows`].
pub(in super::super) const HEADERS: &[&str] =
    &["Cache", "Visibility", "Stored", "Status", "Updated"];

/// Lists the organization's caches.
pub(super) async fn page(cx: &Cx) -> Result<Page, PageError> {
    let caches = shared::caches(cx, &cx.scope_key().await?).await?;
    let can_create = cx.allows("registry.configure");
    let create = ui::button("Create cache", &cx.action_href("cache-create"));
    let table = ui::table(
        "Binary caches",
        HEADERS,
        &rows(&caches),
        ui::empty("No caches", can_create.then(|| create.clone())),
    );
    Ok(Page::new(
        "Binary caches",
        ui::filterable("caches", caches.len(), table),
    )
    .action_if(can_create && !caches.is_empty(), create))
}

/// Bookmarkable entry page for cache creation.
pub(super) fn start(cx: &Cx) -> Page {
    shared::start_page(
        "Create cache",
        "Create cache",
        &cx.action_href("cache-create"),
    )
}

/// Creates a cache and, if asked, connects its first storage.
pub(super) struct CreateCache;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for CreateCache {
    fn meta(&self) -> Meta {
        Meta {
            key: "cache-create",
            permission: "registry.configure",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        let organization = cx.org_slug()?;
        let compressions = COMPRESSIONS
            .iter()
            .map(|(value, label, about)| Choice::new(*value, *label).about(*about))
            .collect();
        Ok(Form::new("Create cache", cx.page_href("caches"))
            .field(
                Field::text("name", "Slug")
                    .hint(format!("Lowercase slug under {organization}/. Permanent."))
                    .placeholder("builds")
                    .required(),
            )
            .field(
                Field::text("title", "Display name")
                    .placeholder("CI builds")
                    .rule(Rule::MaxLength(120)),
            )
            .field(visibility_field("cache"))
            .field(storage::field(cx).await?)
            .field(
                Field::select("compression", "Compression", compressions)
                    .value("zstd")
                    .required(),
            )
            .field(
                Field::text("priority", "Priority")
                    .hint("Lower number is queried first (cache.nixos.org = 40).")
                    .value(DEFAULT_PRIORITY.to_string())
                    .rule(Rule::Range(1, 1_000_000))
                    .required(),
            )
            .field(
                Field::switch("mass_query", "Mass queries")
                    .hint("Disable only on high-latency or per-request billed storage.")
                    .on(true),
            ))
    }

    async fn check(&self, cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        let name = values.get("name");
        if name.is_empty() {
            return Ok(Errors::new());
        }
        let conflict = match segment_problem(name) {
            Some(problem) => Some(problem.to_string()),
            None => name_conflict(cx, &format!("{}/{name}", cx.org_slug()?)).await?,
        };
        Ok(conflict
            .map(|message| ("name".to_string(), message))
            .into_iter()
            .collect())
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let name = values.get("name");
        let slug = format!("{}/{name}", cx.org_slug()?);
        let title = values.optional("title").unwrap_or_else(|| name.to_string());
        let priority = values
            .integer("priority")
            .and_then(|number| u32::try_from(number).ok())
            .ok_or_else(|| ActionError::field("priority", "Enter a whole number."))?;
        let mass_query = values.flag("mass_query");
        let binding = storage::selected(cx, values).await?;
        let desired = pb::BinaryCacheSpec {
            slug: slug.clone(),
            name: title.clone(),
            owner_scope_key: cx.scope_key().await?,
            visibility: values.get("visibility").to_string(),
            nix_priority: priority,
            compression: values.get("compression").to_string(),
            want_mass_query: mass_query,
        };
        let response = cx
            .svc
            .plan_create_binary_cache(
                cx.auth(),
                pb::PlanBinaryCacheMutationRequest {
                    stable_id: slug.clone(),
                    desired: Some(desired),
                    update_mask: [
                        "slug",
                        "name",
                        "owner_scope_key",
                        "visibility",
                        "nix_priority",
                        "compression",
                        "want_mass_query",
                    ]
                    .map(ToString::to_string)
                    .to_vec(),
                    expected_resource_version: String::new(),
                    idempotency_key: key.to_string(),
                },
            )
            .await
            .map_err(|error| {
                shared::taken(
                    error,
                    "name",
                    format!("{slug} is already in use. Choose another slug."),
                )
            })?;

        let mut review = Review::planned(response, format!("create cache {slug}."))?
            .change(Change::add("Slug", &slug))
            .change(Change::add("Display name", title))
            .change(Change::add(
                "Visibility",
                visibility_label(values.get("visibility")),
            ))
            .change(Change::add(
                "Storage",
                binding
                    .as_ref()
                    .map_or("Configure later", |binding| storage::name(binding)),
            ))
            .change(Change::add(
                "Compression",
                compression_label(values.get("compression")),
            ))
            .change(Change::add("Priority", priority.to_string()))
            .change(Change::add(
                "Mass queries",
                if mass_query { "Enabled" } else { "Disabled" },
            ))
            .consequence("Slug is permanent.")
            .consequence("Uploads require verified storage and a signing key.")
            .confirm("Create cache");
        review.warnings.clear();
        Ok(review)
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        let cache = cx
            .svc
            .create_binary_cache(
                cx.auth(),
                confirm!(confirmed, ApplyBinaryCacheMutationRequest),
            )
            .await?
            .cache
            .ok_or_else(|| RpcError::Unavailable("the Hub omitted the new cache".into()))?;
        let storage = storage::finish(
            cx,
            values,
            pb::surface_ref::Target::CacheSlug(cache.slug.clone()),
            &cache.slug,
            &confirmed.idempotency_key,
        )
        .await;
        let settings = |key| shared::cache_href(&cache.slug, key);
        Ok(Receipt::done("Cache created", cx.page_href("caches"))
            .page(html! {
                (storage)
                (ui::section("Next steps", html! {
                    ol {
                        li { a href=(settings("placements")) { "Set primary replica" } }
                        li { a href=(settings("signing")) { "Add signing key" } }
                        li { a href=(settings("integrations")) { "Attach to registry" } }
                    }
                }))
            })
            .link("Open cache", settings("overview")))
    }
}
