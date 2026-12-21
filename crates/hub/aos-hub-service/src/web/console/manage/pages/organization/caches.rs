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
use crate::web::console::manage::form::{Choice, Errors, Field, Form, Rule, Step};
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::values::Values;

/// Priority of cache.nixos.org, which new caches match.
const DEFAULT_PRIORITY: i64 = 40;

const COMPRESSIONS: &[(&str, &str, &str)] = &[
    (
        "zstd",
        "Zstandard (recommended)",
        "Fast to download and unpack. Right for almost everyone.",
    ),
    (
        "xz",
        "xz",
        "Smaller downloads, but much slower to pack and unpack.",
    ),
    (
        "none",
        "No compression",
        "For content that's already compressed, or a very fast local network.",
    ),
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
                    @else if !cache.signed { (ui::badge(Tone::Warn, "Not signed")) }
                    @else { (ui::badge(Tone::Good, "Ready")) }
                },
                html! { (ui::time(cache.updated_at.max(cache.created_at))) },
            ]
        })
        .collect()
}

/// Column headings matching [`rows`].
pub(in super::super) const HEADERS: &[&str] =
    &["Cache", "Visible to", "Stored", "Status", "Last changed"];

/// Lists the organization's caches.
pub(super) async fn page(cx: &Cx) -> Result<Page, PageError> {
    let caches = shared::caches(cx, &cx.scope_key().await?).await?;
    let can_create = cx.allows("registry.configure");
    let create = ui::button("Create cache", &cx.action_href("cache-create"));
    let table = ui::table(
        "Binary caches",
        HEADERS,
        &rows(&caches),
        ui::empty(
            "No caches yet",
            "A binary cache stores finished builds, so machines and CI download them instead of building again.",
            can_create.then(|| create.clone()),
        ),
    );
    Ok(Page::new(
        "Binary caches",
        ui::filterable("caches", caches.len(), table),
    )
    .lead("Caches store finished builds, so nobody has to build the same thing twice.")
    .action_if(can_create && !caches.is_empty(), create))
}

/// Explains cache creation at its bookmarkable address.
pub(super) fn start(cx: &Cx) -> Page {
    shared::start_page(
        "Create a binary cache",
        "A cache stores finished builds, so machines and CI download them instead of building again.",
        &[
            "Decide on a short name. It becomes a permanent part of the cache's address.",
            "Know where files should be stored, or decide that later.",
        ],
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
        Ok(Form::new("Create a binary cache", cx.page_href("caches"))
            .intro("You can change everything except the address later.")
            .step(
                Step::new("Name")
                    .field(
                        Field::text("name", "Address")
                            .hint(format!("Lowercase and permanent, like {organization}/builds."))
                            .placeholder("builds")
                            .required(),
                    )
                    .field(
                        Field::text("title", "Display name")
                            .hint("Optional. Shown in lists instead of the address.")
                            .placeholder("CI builds")
                            .rule(Rule::MaxLength(120)),
                    ),
            )
            .step(
                Step::new("Visibility")
                    .about("Builds can contain private source code or configuration. Start private if you're unsure.")
                    .field(visibility_field("cache")),
            )
            .step(storage::step(cx, "cache").await?)
            .step(
                Step::new("Fine-tuning")
                    .about("The defaults suit almost everyone. Change them only if you have a reason to.")
                    .field(Field::cards("compression", "How are uploads compressed?", compressions).value("zstd").required())
                    .field(
                        Field::text("priority", "Priority")
                            .hint("Machines that use several caches ask the one with the lowest number first.")
                            .help("The public NixOS cache uses 40. Use a lower number, such as 30, to have this cache asked before it.")
                            .value(DEFAULT_PRIORITY.to_string())
                            .rule(Rule::Range(1, 1_000_000))
                            .required(),
                    )
                    .field(
                        Field::switch("mass_query", "Let clients check many files at once")
                            .hint("Speeds up large downloads. Turn it off only if your storage charges per lookup.")
                            .on(true),
                    ),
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
                    format!("{slug} is already in use. Choose another name."),
                )
            })?;

        let mut review = Review::planned(response, format!("create the cache {slug}."))?
            .change(Change::add("Address", &slug))
            .change(Change::add("Display name", title))
            .change(Change::add(
                "Visible to",
                visibility_label(values.get("visibility")),
            ))
            .change(Change::add(
                "Storage",
                binding
                    .as_ref()
                    .map_or("Decide later", |binding| storage::name(binding)),
            ))
            .change(Change::add(
                "Compression",
                compression_label(values.get("compression")),
            ))
            .change(Change::add("Priority", priority.to_string()))
            .change(Change::add(
                "Bulk lookups",
                if mass_query { "Allowed" } else { "Not allowed" },
            ))
            .consequence("The address is permanent.")
            .consequence(
                "Builds can be uploaded once its storage is ready and a signing key is set.",
            )
            .confirm("Create cache");
        // Replaced by the consequences above, which avoid internal terms.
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
                (ui::section("What's next", "", html! {
                    ol {
                        li { a href=(settings("placements")) { "Choose where uploads go" } ", once storage has been checked." }
                        li { a href=(settings("signing")) { "Set a signing key" } ", so machines can trust what they download." }
                        li { a href=(settings("integrations")) { "Use it in a registry" } ", so everyone who uses the registry gets the cache too." }
                    }
                }))
            })
            .link("Open the cache", settings("overview")))
    }
}
