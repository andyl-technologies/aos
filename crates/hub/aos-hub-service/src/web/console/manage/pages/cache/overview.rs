//! Cache overview: setup status, usage, client configuration, and settings.

use aos_hub_api as pb;
use maud::{Html, html};

use super::super::Page;
use super::settings::{compression_label, visibility_label};
use super::shared::{bytes, client_url, count, integrations, topology, usage};
use crate::service::RpcError;
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::problem::PageError;
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::viz;

/// Renders cache setup banner, usage, client configuration, and settings.
pub(super) async fn page(cx: &Cx) -> Result<Page, PageError> {
    let cache = cx.cache().await?;
    let topology = topology(cx).await?;
    let public_key = public_key(cx, &cache).await?;
    let connected = integrations(cx).await?;
    let limits = Limits::load(cx).await?;

    let url = topology.as_ref().and_then(client_url).map(str::to_string);
    let can_configure = cx.allows("registry.configure");
    let incomplete = incomplete_steps(cx, &cache, url.is_some(), public_key.is_some(), &connected);
    let running = topology
        .as_ref()
        .map_or(0, |topology| topology.active_operations.len());

    let settings_actions = html! {
        @if can_configure {
            (ui::button_secondary("Rename", &cx.action_href("cache-details")))
            (ui::button_secondary("Change visibility", &cx.action_href("cache-visibility")))
            (ui::button_secondary("Edit client", &cx.action_href("cache-client")))
        }
    };

    let body = html! {
        @if !incomplete.is_empty() && can_configure {
            (setup_banner(&incomplete))
        }
        @if running > 0 {
            (ui::note(Tone::Busy, "Operations running", html! {
                p { (count(running as u64, "operation")) " active. "
                    a href=(cx.page_href("operations")) { "View operations" } }
            }))
        }
        (ui::section("Usage", limits.render(cx, &cache)))
        @if let Some(url) = url.as_deref() {
            (ui::section("Client setup", client_setup(cx, &cache, url, public_key.as_deref())))
        } @else if !can_configure || incomplete.is_empty() {
            (missing_route_prompt(cx, topology.is_some()))
        }
        (ui::section_with("Settings", settings_actions, ui::facts(&[
            ("Slug", html! { code { (cache.slug) } }),
            ("Display name", html! { (cache.name) }),
            ("Visibility", html! { (visibility_label(&cache.visibility)) }),
            ("Priority", html! { (cache.nix_priority) }),
            ("Mass queries", html! { @if cache.want_mass_query { "Enabled" } @else { "Disabled" } }),
            ("Compression", html! { (compression_label(&cache.compression)) }),
            ("Created", ui::time(cache.created_at)),
            ("Updated", ui::time(cache.updated_at)),
        ])))
    };

    let title = if cache.name.is_empty() {
        cache.slug.clone()
    } else {
        cache.name.clone()
    };
    let page = Page::new(title, body)
        .action_if(
            url.is_none() && topology.is_some() && can_configure,
            ui::button("Add route", &cx.page_href("delivery")),
        )
        .action(ui::button_secondary(
            "View cache",
            &format!("/{}", cache.slug),
        ));
    Ok(page)
}

fn incomplete_steps(
    cx: &Cx,
    cache: &pb::BinaryCache,
    has_url: bool,
    has_key: bool,
    connected: &[pb::CacheIntegration],
) -> Vec<(&'static str, String)> {
    let mut steps = Vec::new();
    if cache.placement_count == 0 {
        steps.push(("Add storage", cx.page_href("placements")));
    }
    if !has_url {
        steps.push(("Add route", cx.page_href("delivery")));
    }
    if !has_key {
        steps.push(("Add signing key", cx.page_href("signing")));
    }
    if connected.is_empty() {
        steps.push(("Connect registry", cx.action_href("cache-connect")));
    }
    steps
}

fn setup_banner(steps: &[(&'static str, String)]) -> Html {
    ui::note(
        Tone::Warn,
        "Setup incomplete",
        html! {
            p {
                "Remaining: "
                @for (index, (label, href)) in steps.iter().enumerate() {
                    @if index > 0 { " · " }
                    a href=(href) { (label) }
                }
            }
        },
    )
}

fn missing_route_prompt(cx: &Cx, delivery_visible: bool) -> Html {
    if delivery_visible {
        ui::note(
            Tone::Quiet,
            "No route configured",
            html! {
                p { a href=(cx.page_href("delivery")) { "Add route" } " to serve Nix clients." }
            },
        )
    } else {
        ui::note(
            Tone::Quiet,
            "No route available",
            html! { p { "Ask an administrator for the cache URL." } },
        )
    }
}

/// Reads the key clients should trust, in `name:base64` form.
///
/// The cache's public page shows the same key, so any reader may see it.
async fn public_key(cx: &Cx, cache: &pb::BinaryCache) -> Result<Option<String>, PageError> {
    let key = cx
        .deps
        .db
        .active_signing_key_for_usage(&cache.stable_id, "narinfo")
        .await
        .map_err(RpcError::internal)?;
    Ok(key.and_then(|key| {
        aos_hub_model::nix_sign::nix_public_key_from_raw(&key.name, &key.public_key).ok()
    }))
}

fn client_setup(cx: &Cx, cache: &pb::BinaryCache, url: &str, public_key: Option<&str>) -> Html {
    html! {
        h3 { "nix.conf" }
        (ui::copyable(&format!("extra-substituters = {url}")))
        @if let Some(key) = public_key {
            (ui::copyable(&format!("extra-trusted-public-keys = {key}")))
        } @else {
            (ui::note(Tone::Warn, "Unsigned cache", html! {
                p { "Nix rejects unsigned paths without a trusted key. "
                    a href=(cx.page_href("signing")) { "Add signing key" } }
            }))
        }
        @if cache.visibility != "public" {
            p.dim { "Requires a token. "
                @if cx.allows("tokens.self") { a href=(cx.page_href("tokens")) { "Create token" } } }
        }
        h3 { "Push" }
        (ui::copyable(&format!("aos cache push --to {url} <store-path>")))
    }
}

/// Limits that apply to what a cache stores.
struct Limits {
    policy: Option<pb::CacheGcPolicy>,
    organization: Option<OrganizationQuota>,
}

/// The organization's combined storage and its limits.
struct OrganizationQuota {
    used_bytes: u64,
    used_objects: u64,
    max_bytes: Option<u64>,
    max_objects: Option<u64>,
}

impl Limits {
    async fn load(cx: &Cx) -> Result<Self, PageError> {
        let request = pb::GetCacheGcPolicyRequest {
            cache_id: cx.cache_slug()?.to_string(),
        };
        let policy = match cx.svc.get_cache_gc_policy(cx.auth(), request).await {
            Ok(response) => response.policy,
            Err(error) if error.code() == "not_found" => None,
            Err(error) => return Err(error.into()),
        };
        Ok(Self {
            policy,
            organization: organization_quota(cx).await?,
        })
    }

    fn render(&self, cx: &Cx, cache: &pb::BinaryCache) -> Html {
        let policy = self.policy.clone().unwrap_or_default();
        let stored = policy.soft_max_bytes.map_or_else(
            || bytes(cache.used_bytes),
            |limit| {
                usage(
                    &bytes(cache.used_bytes),
                    &bytes(limit),
                    cache.used_bytes,
                    limit,
                )
            },
        );
        let objects = policy.soft_max_objects.map_or_else(
            || count(cache.object_count, "object"),
            |limit| {
                usage(
                    &cache.object_count.to_string(),
                    &count(limit, "object"),
                    cache.object_count,
                    limit,
                )
            },
        );
        let over = policy
            .soft_max_bytes
            .is_some_and(|limit| cache.used_bytes > limit)
            || policy
                .soft_max_objects
                .is_some_and(|limit| cache.object_count > limit);

        let mut rows = vec![
            ("Stored", html! { (stored) }),
            (
                "Objects",
                html! { a href=(cx.page_href("objects")) { (objects) } },
            ),
            (
                "Storage",
                html! { a href=(cx.page_href("placements")) { (count(cache.placement_count, "replica")) } },
            ),
            (
                "Retained",
                html! { a href=(cx.page_href("retention")) { (count(cache.retention_root_count, "object")) } },
            ),
        ];
        if let Some(quota) = &self.organization {
            let org_storage = quota.max_bytes.map_or_else(
                || format!("{} (no limit)", bytes(quota.used_bytes)),
                |max| usage(&bytes(quota.used_bytes), &bytes(max), quota.used_bytes, max),
            );
            rows.push(("Org storage", html! { (org_storage) }));
            if let Some(max) = quota.max_objects {
                rows.push((
                    "Org objects",
                    html! { (usage(&quota.used_objects.to_string(), &max.to_string(), quota.used_objects, max)) },
                ));
            }
        }

        html! {
            (ui::facts(&rows))
            @if over {
                (ui::note(Tone::Warn, "Over size target", html! {
                    p { a href=(cx.page_href("gc")) { "Preview cleanup" }
                        " or raise target in cleanup settings." }
                }))
            }
            @if let Some(quota) = &self.organization {
                @if let Some(max) = quota.max_bytes {
                    (quota.proportion(cache, max))
                }
            }
        }
    }
}

impl OrganizationQuota {
    fn proportion(&self, cache: &pb::BinaryCache, max: u64) -> Html {
        let elsewhere = self.used_bytes.saturating_sub(cache.used_bytes);
        let available = max.saturating_sub(self.used_bytes);
        html! {
            (viz::proportion("Organization storage", &[
                (viz::Share::Keep, "This cache", cache.used_bytes, bytes(cache.used_bytes)),
                (viz::Share::Hold, "Other resources", elsewhere, bytes(elsewhere)),
                (viz::Share::Free, "Available", available, bytes(available)),
            ]))
            p.dim { "Uploads stop at organization limit." }
        }
    }
}

/// Reads the owning organization's limits for people who manage the cache.
///
/// No service method exposes quotas, so this reads the shared database. It is
/// limited to configurators because the total covers resources that an ordinary
/// reader of this cache may not be able to see.
async fn organization_quota(cx: &Cx) -> Result<Option<OrganizationQuota>, PageError> {
    let Ok(slug) = cx.org_slug() else {
        return Ok(None);
    };
    if !cx.allows("registry.configure") {
        return Ok(None);
    }
    let database = &cx.deps.db;
    let Some(organization) = database
        .org_by_slug(slug)
        .await
        .map_err(RpcError::internal)?
    else {
        return Ok(None);
    };
    let quota = database
        .org_quota(organization.id)
        .await
        .map_err(RpcError::internal)?;
    let used = database
        .org_usage(organization.id)
        .await
        .map_err(RpcError::internal)?;

    let unsigned = |value: i64| u64::try_from(value).unwrap_or_default();
    Ok(Some(OrganizationQuota {
        used_bytes: unsigned(used.used_bytes),
        used_objects: unsigned(used.object_count),
        max_bytes: quota.max_bytes.map(unsigned),
        max_objects: quota.max_objects.map(unsigned),
    }))
}
