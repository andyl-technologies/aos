//! Cache overview: readiness, usage, and how to use the cache from Nix.

use aos_hub_api as pb;
use maud::{Html, html};

use super::super::Page;
use super::settings::{compression_label, visibility_about, visibility_label};
use super::shared::{bytes, client_url, count, integrations, topology, usage};
use crate::service::RpcError;
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::problem::PageError;
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::viz::{self, Task};

/// Renders cache health, usage, client setup, and settings.
pub(super) async fn page(cx: &Cx) -> Result<Page, PageError> {
    let cache = cx.cache().await?;
    let topology = topology(cx).await?;
    let public_key = public_key(cx, &cache).await?;
    let connected = integrations(cx).await?;
    let limits = Limits::load(cx).await?;

    let url = topology.as_ref().and_then(client_url).map(str::to_string);
    let can_configure = cx.allows("registry.configure");
    let change = |key: &str, label: &str| {
        html! { @if can_configure { (ui::button_secondary(label, &cx.action_href(key))) } }
    };

    let tasks = setup_tasks(cx, &cache, url.is_some(), public_key.is_some(), &connected);
    let unfinished = tasks.iter().any(|task| !task.done);
    let running = topology
        .as_ref()
        .map_or(0, |topology| topology.active_operations.len());

    let body = html! {
        @if unfinished && can_configure {
            (ui::section("Finish setting up", "Each step is checked against the live configuration.", viz::checklist(&tasks)))
        }
        @if running > 0 {
            (ui::note(Tone::Busy, "Work is in progress", html! {
                p { (count(running as u64, "operation")) " running on this cache. "
                    a href=(cx.page_href("operations")) { "Follow progress" } }
            }))
        }
        (ui::section("Usage", "What this cache stores now.", limits.render(cx, &cache)))
        (ui::section("Use this cache", "Settings for machines that download from here.",
            client_setup(cx, &cache, url.as_deref(), public_key.as_deref(), topology.is_some())))
        (ui::section_with("Visibility", "Who can download from this cache.",
            change("cache-visibility", "Change visibility"), ui::facts(&[
                ("Visible to", html! { strong { (visibility_label(&cache.visibility)) } " " span.dim { (visibility_about(&cache.visibility)) } }),
            ])))
        (ui::section_with("Client behavior", "How Nix treats this cache next to others.",
            change("cache-client", "Edit"), ui::facts(&[
                ("Priority", html! { (cache.nix_priority) " " span.dim { (priority_about(cache.nix_priority)) } }),
                ("Bulk lookups", html! { @if cache.want_mass_query { "Allowed" } @else { "Discouraged" } }),
                ("Compression", html! { (compression_label(&cache.compression)) }),
            ])))
        (ui::section_with("Details", "", change("cache-details", "Rename"), ui::facts(&[
            ("Name", html! { (cache.name) }),
            ("Address name", html! { code { (cache.slug) } }),
            ("Created", ui::time(cache.created_at)),
            ("Settings changed", ui::time(cache.updated_at)),
        ])))
    };

    let title = if cache.name.is_empty() {
        cache.slug.clone()
    } else {
        cache.name.clone()
    };
    Ok(Page::new(title, body)
        .lead("A binary cache stores ready-made builds, so machines can download them instead of building from source.")
        .action(ui::button_secondary("View cache", &format!("/{}", cache.slug))))
}

/// Compares the default Nix cache priority with this cache's.
fn priority_about(priority: u32) -> &'static str {
    match priority {
        0..40 => "Asked before cache.nixos.org, which uses 40.",
        40 => "The same as cache.nixos.org.",
        _ => "Asked after cache.nixos.org, which uses 40.",
    }
}

fn setup_tasks(
    cx: &Cx,
    cache: &pb::BinaryCache,
    has_url: bool,
    has_key: bool,
    connected: &[pb::CacheIntegration],
) -> Vec<Task> {
    let link = |label: &str, href: String| Some((label.to_string(), href));
    vec![
        Task {
            title: "Choose where files are stored".into(),
            about: "A cache needs at least one storage location before it can accept files.".into(),
            done: cache.placement_count > 0,
            action: link("Open storage", cx.page_href("placements")),
        },
        Task {
            title: "Give it an address".into(),
            about: "Clients download from a delivery address. Uploads need one too.".into(),
            done: has_url,
            action: link("Open delivery", cx.page_href("delivery")),
        },
        Task {
            title: "Sign what it serves".into(),
            about: "Nix refuses unsigned files by default, so clients need a key to check.".into(),
            done: has_key,
            action: link("Open signing keys", cx.page_href("signing")),
        },
        Task {
            title: "Connect a registry".into(),
            about:
                "Decides which registry's clients use this cache, and which releases it must keep."
                    .into(),
            done: !connected.is_empty(),
            action: link("Connect", cx.action_href("cache-connect")),
        },
    ]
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

fn client_setup(
    cx: &Cx,
    cache: &pb::BinaryCache,
    url: Option<&str>,
    public_key: Option<&str>,
    delivery_visible: bool,
) -> Html {
    let Some(url) = url else {
        return if delivery_visible {
            ui::empty(
                "This cache has no address yet",
                "Add a delivery route. The settings to copy then appear here.",
                Some(ui::button_secondary(
                    "Open delivery",
                    &cx.page_href("delivery"),
                )),
            )
        } else {
            html! { p.dim { "You don't have permission to see this cache's address. Ask an administrator for it." } }
        };
    };

    html! {
        h3 { "Download" }
        p { "Add these lines to " code { "/etc/nix/nix.conf" } " on each machine." }
        (ui::copyable(&format!("extra-substituters = {url}")))
        @if let Some(key) = public_key {
            (ui::copyable(&format!("extra-trusted-public-keys = {key}")))
            p.dim { "The key lets Nix prove that a download came from this cache and wasn't altered." }
        } @else {
            (ui::note(Tone::Warn, "Nothing signs this cache's files", html! {
                p { "Nix rejects unsigned downloads unless a machine is told to skip the check. "
                    a href=(cx.page_href("signing")) { "Assign a signing key" } "." }
            }))
        }
        @if cache.visibility != "public" {
            p { "Downloads need a token, because this cache isn't open to everyone. "
                @if cx.allows("tokens.self") { a href=(cx.page_href("tokens")) { "Create one" } "." } }
        }
        h3 { "Upload" }
        p { "Push a build and everything it needs from the command line or CI." }
        (ui::copyable(&format!("aos cache push --to {url} <store-path-or-package>")))
        p { "Or " a href=(cx.page_href("objects")) { "upload from this browser" } "." }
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

        html! {
            (ui::facts(&[
                ("Stored", html! { (stored) }),
                ("Objects", html! { a href=(cx.page_href("objects")) { (objects) } }),
                ("Storage locations", html! { a href=(cx.page_href("placements")) { (cache.placement_count) } }),
                ("Kept by rules and pins", html! { a href=(cx.page_href("retention")) { (count(cache.retention_root_count, "object")) } }),
            ]))
            @if over {
                (ui::note(Tone::Warn, "This cache is over its size target", html! {
                    p { "Uploads still work. " a href=(cx.page_href("gc")) { "Clean up unused objects" }
                        " or raise the target in the cleanup settings." }
                }))
            }
            @if let Some(quota) = &self.organization { (quota.render(cache)) }
        }
    }
}

impl OrganizationQuota {
    fn render(&self, cache: &pb::BinaryCache) -> Html {
        let elsewhere = self.used_bytes.saturating_sub(cache.used_bytes);
        let available = |max: u64| max.saturating_sub(self.used_bytes);
        html! {
            h3 { "Organization limit" }
            @if let Some(max) = self.max_bytes {
                (viz::proportion("Organization storage", &[
                    (viz::Share::Keep, "This cache", cache.used_bytes, bytes(cache.used_bytes)),
                    (viz::Share::Hold, "Everything else", elsewhere, bytes(elsewhere)),
                    (viz::Share::Free, "Available", available(max), bytes(available(max))),
                ]))
                p { "The organization uses " (usage(&bytes(self.used_bytes), &bytes(max), self.used_bytes, max))
                    ". Uploads are refused at the limit." }
            } @else {
                p { "The organization uses " (bytes(self.used_bytes)) " and has no storage limit." }
            }
            @if let Some(max) = self.max_objects {
                p { "Objects: " (usage(&self.used_objects.to_string(), &max.to_string(), self.used_objects, max)) "." }
            }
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
