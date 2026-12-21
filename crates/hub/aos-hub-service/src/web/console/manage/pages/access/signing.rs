//! Signing keys: which public keys exist, and what each one verifies.
//!
//! The Hub never holds a private key. It stores public keys, and each thing
//! that is signed (a registry's releases, one channel, a cache's objects) is
//! checked against the exact key version assigned to it. Replacing a key adds
//! a version; assignments move only when someone moves them:
//!
//! ```text
//! replace key ──► version 2 is current ──► assign version 2 ──► rotation done
//!                 version 1 still verifies   for each use
//! ```

use aos_hub_api as pb;
use aos_hub_ui::ConsoleScope;
use maud::{Html, html};

use super::super::Page;
use crate::service::RpcError;
use crate::web::console::manage::cx::{Cx, PAGE_SIZE, collect};
use crate::web::console::manage::problem::PageError;
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::viz::{self, Task};

/// Most uses one page looks up. Each needs its own query, and an organization
/// can have thousands of channels.
const USE_LIMIT: usize = 200;

/// State of a key version or assignment that is in force.
pub(super) const ACTIVE: &str = "active";

/// A scope whose keys can be used here.
pub(super) struct KeyScope {
    /// Canonical scope key.
    pub(super) key: String,
    /// How it reads in a table, such as "This registry".
    pub(super) label: String,
}

/// One thing whose signatures are checked.
pub(super) struct Use {
    /// Identity of the consumer.
    pub(super) consumer: String,
    /// Wire name of the purpose.
    pub(super) purpose: &'static str,
    /// What is signed, such as "Releases of acme/tools".
    pub(super) label: String,
    /// The current or last assignment.
    pub(super) usage: Option<pb::SigningKeyUsage>,
}

impl Use {
    /// Identifies the use in a URL or form.
    pub(super) fn id(&self) -> String {
        format!("{}|{}", self.purpose, self.consumer)
    }

    /// Returns the assignment when it is in force.
    pub(super) fn assignment(&self) -> Option<&pb::SigningKeyUsage> {
        self.usage.as_ref().filter(|usage| usage.state == ACTIVE)
    }

    /// Returns whether the use relies on the key, at any version.
    pub(super) fn relies_on(&self, key: &pb::SigningKey) -> bool {
        self.assignment()
            .is_some_and(|usage| usage.signing_key_stable_id == key.stable_id)
    }
}

/// Everything known about signing at the current scope.
pub(super) struct Signing {
    /// Scopes with usable keys, nearest first.
    pub(super) scopes: Vec<KeyScope>,
    /// Keys of those scopes.
    pub(super) keys: Vec<pb::SigningKey>,
    /// Things that can be assigned a key.
    pub(super) uses: Vec<Use>,
    /// Whether some uses were left out to keep the page fast.
    truncated: bool,
}

impl Signing {
    /// Finds a key by its identity.
    pub(super) fn key(&self, stable_id: &str) -> Option<&pb::SigningKey> {
        self.keys.iter().find(|key| key.stable_id == stable_id)
    }

    /// Finds a use by [`Use::id`].
    pub(super) fn find_use(&self, id: &str) -> Option<&Use> {
        self.uses.iter().find(|candidate| candidate.id() == id)
    }

    /// Names the scope that owns a key.
    pub(super) fn owner(&self, key: &pb::SigningKey) -> &str {
        self.scopes
            .iter()
            .find(|scope| scope.key == key.scope_key)
            .map_or("", |scope| &scope.label)
    }
}

/// Returns the latest version of a key.
pub(super) fn latest(key: &pb::SigningKey) -> pb::SigningKeyGeneration {
    key.latest_generation.clone().unwrap_or_default()
}

/// Returns whether a key can still be assigned and replaced.
pub(super) fn is_active(key: &pb::SigningKey) -> bool {
    latest(key).state == ACTIVE
}

/// Loads keys and uses for the current scope.
///
/// # Errors
///
/// Returns not-found, permission, or service failures.
pub(super) async fn load(cx: &Cx) -> Result<Signing, PageError> {
    let (scopes, mut uses, truncated) = match &cx.route.scope {
        ConsoleScope::Organization { slug } => organization_uses(cx, slug).await?,
        ConsoleScope::Registry { path } => {
            let registry = cx.registry().await?;
            let scopes = resource_scopes(
                "This registry",
                &registry.authorization_scope_key,
                &registry.owner_scope_key,
            );
            let uses = registry_uses(cx, &registry, path, false).await?;
            (scopes, uses, false)
        }
        ConsoleScope::Cache { .. } => {
            let cache = cx.cache().await?;
            let scopes = resource_scopes(
                "This cache",
                &cache.authorization_scope_key,
                &cache.owner_scope_key,
            );
            let uses = vec![cache_use(
                &cache,
                "Everything uploaded to this cache".into(),
            )];
            (scopes, uses, false)
        }
        _ => return Err(PageError::NotFound),
    };

    let mut readable = Vec::new();
    let mut keys = Vec::new();
    for (index, scope) in scopes.into_iter().enumerate() {
        match keys_at(cx, &scope.key).await {
            Ok(found) => {
                keys.extend(found);
                readable.push(scope);
            }
            // Managing one registry doesn't imply managing its owner's keys.
            Err(RpcError::PermissionDenied(_)) if index > 0 => {}
            Err(error) => return Err(error.into()),
        }
    }

    let truncated = truncated || uses.len() > USE_LIMIT;
    uses.truncate(USE_LIMIT);
    for entry in &mut uses {
        entry.usage = usage_of(cx, entry).await?;
    }
    Ok(Signing {
        scopes: readable,
        keys,
        uses,
        truncated,
    })
}

fn resource_scopes(label: &str, own: &str, owner: &str) -> Vec<KeyScope> {
    let owner_label = if owner.starts_with("project:") {
        "The project"
    } else {
        "The organization"
    };
    vec![
        KeyScope {
            key: own.to_string(),
            label: label.to_string(),
        },
        KeyScope {
            key: owner.to_string(),
            label: owner_label.to_string(),
        },
    ]
}

/// Lists what an organization's own keys can verify: only resources it owns
/// directly, since a project's resources use the project's keys.
async fn organization_uses(
    cx: &Cx,
    slug: &str,
) -> Result<(Vec<KeyScope>, Vec<Use>, bool), PageError> {
    let scope = cx.scope_key().await?;
    let registries = collect(|page_token| async move {
        cx.svc
            .list_registries(
                cx.auth(),
                pb::ListRegistriesRequest {
                    page_size: PAGE_SIZE,
                    page_token,
                },
            )
            .await
            .map(|page| (page.registries, page.next_page_token))
    })
    .await?;
    let owner = scope.as_str();
    let caches = collect(|page_token| async move {
        cx.svc
            .list_binary_caches(
                cx.auth(),
                pb::ListBinaryCachesRequest {
                    owner_scope_key: owner.to_string(),
                    page_size: PAGE_SIZE,
                    page_token,
                },
            )
            .await
            .map(|page| (page.caches, page.next_page_token))
    })
    .await?;

    let mut uses: Vec<Use> = caches
        .iter()
        .filter(|cache| cache.owner_scope_key == scope)
        .map(|cache| cache_use(cache, format!("Uploads to the cache {}", cache.slug)))
        .collect();
    let mut truncated = false;
    for registry in registries
        .iter()
        .filter(|registry| registry.owner_scope_key == scope)
    {
        if uses.len() >= USE_LIMIT {
            truncated = true;
            break;
        }
        uses.extend(registry_uses(cx, registry, &registry.slug, true).await?);
    }
    let scopes = vec![KeyScope {
        key: scope,
        label: format!("Organization {slug}"),
    }];
    Ok((scopes, uses, truncated))
}

fn cache_use(cache: &pb::BinaryCache, label: String) -> Use {
    Use {
        consumer: cache.stable_id.clone(),
        purpose: "narinfo",
        label,
        usage: None,
    }
}

async fn registry_uses(
    cx: &Cx,
    registry: &pb::Registry,
    slug: &str,
    qualified: bool,
) -> Result<Vec<Use>, RpcError> {
    let channels = collect(|page_token| async move {
        cx.svc
            .list_channels(
                cx.auth(),
                pb::ListChannelsRequest {
                    slug: slug.to_string(),
                    page_size: PAGE_SIZE,
                    page_token,
                },
            )
            .await
            .map(|page| (page.channels, page.next_page_token))
    })
    .await?;
    let suffix = if qualified {
        format!(" of {slug}")
    } else {
        String::new()
    };
    let mut uses = vec![Use {
        consumer: registry.stable_id.clone(),
        purpose: "registry_publication",
        label: format!("Releases{suffix}"),
        usage: None,
    }];
    uses.extend(channels.into_iter().map(|channel| Use {
        consumer: channel_consumer(&registry.stable_id, &channel.name),
        purpose: "channel_frontier",
        label: format!("The {} channel{suffix}", channel.name),
        usage: None,
    }));
    Ok(uses)
}

/// Builds the identity under which one channel is assigned a key.
fn channel_consumer(registry_stable_id: &str, channel: &str) -> String {
    format!("channel:{registry_stable_id}:{channel}")
}

async fn keys_at(cx: &Cx, scope: &str) -> Result<Vec<pb::SigningKey>, RpcError> {
    collect(|page_token| async move {
        cx.svc
            .list_signing_keys(
                cx.auth(),
                pb::ListSigningKeysRequest {
                    scope_key: scope.to_string(),
                    page_size: PAGE_SIZE,
                    page_token,
                },
            )
            .await
            .map(|page| (page.signing_keys, page.next_page_token))
    })
    .await
}

async fn usage_of(cx: &Cx, entry: &Use) -> Result<Option<pb::SigningKeyUsage>, RpcError> {
    match cx
        .svc
        .get_signing_key_usage(
            cx.auth(),
            pb::GetSigningKeyUsageRequest {
                consumer_stable_id: entry.consumer.clone(),
                purpose: entry.purpose.to_string(),
            },
        )
        .await
    {
        Ok(response) => Ok(response.usage),
        Err(RpcError::NotFound(_)) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Renders keys, what they verify, and any unfinished rotation.
pub(super) async fn page(cx: &Cx) -> Result<Page, PageError> {
    let signing = load(cx).await?;
    let add = ui::button("Add a key", &cx.action_href("signing-enroll"));
    let body = html! {
        @for key in signing.keys.iter().filter(|key| is_active(key)) { (rotation(cx, &signing, key)) }
        (ui::section("What gets checked", "Assign the key that signs each of these, so the Hub can check it.", html! {
            (use_table(cx, &signing))
            @if signing.truncated { p.dim { "Only the first " (USE_LIMIT) " are shown. Open a registry or cache to see all of its own." } }
        }))
        (ui::section("Keys", "Public keys only. Private keys stay with whoever signs.", key_table(cx, &signing)))
        (ui::section("How replacing a key works", "You can replace a key without interrupting anyone.", html! {
            ol {
                li { "Create a new key pair on the machine that signs." }
                li { "Replace the key here, using the new public key. The old version keeps verifying what it already covers." }
                li { "Move each use to the new version, at the moment you start signing with the new private key." }
                @if matches!(cx.route.scope, ConsoleScope::Cache { .. }) {
                    li { "Ask people who use this cache to add the new public key to trusted-public-keys. They should keep the old one for objects it signed." }
                } @else {
                    li { "Keep the old public key among the registry's trusted keys while releases it signed are still published." }
                }
                li { "Destroy the old private key." }
            }
            p { "If a private key has leaked, do all of this straight away, then check recently published content for anything that isn't yours." }
        }))
    };
    Ok(Page::new("Signing keys", body)
        .lead("Signatures prove that content came from you and wasn't altered. The Hub checks them with the public keys listed here.")
        .action_if(!signing.keys.is_empty(), add))
}

/// Shows the remaining steps while some uses rely on an older key version.
fn rotation(cx: &Cx, signing: &Signing, key: &pb::SigningKey) -> Html {
    let current = latest(key).generation;
    let relying: Vec<_> = signing
        .uses
        .iter()
        .filter(|entry| entry.relies_on(key))
        .collect();
    let is_behind = |entry: &Use| {
        entry
            .assignment()
            .is_some_and(|usage| usage.signing_key_generation < current)
    };
    if !relying.iter().any(|entry| is_behind(entry)) {
        return html! {};
    }

    let mut tasks = vec![Task {
        title: format!("Replace {}", key.name),
        about: format!("Version {current} is ready to use."),
        done: true,
        action: None,
    }];
    tasks.extend(relying.iter().map(|entry| {
        let behind = is_behind(entry);
        Task {
            title: entry.label.clone(),
            about: if behind {
                "Still checked against the old key. Move it when you start signing with the new one."
            } else {
                "Checked against the new key."
            }
            .to_string(),
            done: !behind,
            action: behind.then(|| {
                let id = entry.id();
                (
                    "Move to new version".to_string(),
                    cx.action_href_with("signing-use", &[("for", &id), ("key", &key.stable_id)]),
                )
            }),
        }
    }));
    ui::section(
        &format!("Finish replacing {}", key.name),
        "Some uses still rely on the old version.",
        viz::checklist(&tasks),
    )
}

fn use_table(cx: &Cx, signing: &Signing) -> Html {
    let can_assign = signing.keys.iter().any(is_active);
    let rows: Vec<Vec<Html>> = signing
        .uses
        .iter()
        .map(|entry| {
            let id = entry.id();
            let assigned = entry.assignment();
            vec![
                html! { (entry.label) },
                html! { (assigned_key(signing, assigned)) },
                html! {
                    @if assigned.is_some() { (ui::badge(Tone::Good, "Checked")) } @else { (ui::badge(Tone::Quiet, "No key assigned")) }
                },
                html! {
                    @if can_assign {
                        a href=(cx.action_href_with("signing-use", &[("for", &id)])) {
                            @if assigned.is_some() { "Change key" } @else { "Assign a key" }
                            span.sr-only { " for " (entry.label) }
                        }
                    }
                    @if assigned.is_some() {
                        " "
                        a href=(cx.action_href_with("signing-stop", &[("for", &id)])) { "Stop checking" span.sr-only { " " (entry.label) } }
                    }
                },
            ]
        })
        .collect();
    ui::filterable(
        "uses",
        rows.len(),
        ui::table(
            "What gets checked",
            &["What", "Key", "Status", "Actions"],
            &rows,
            ui::empty(
                "Nothing here can be signed yet",
                "Create a registry or cache that belongs to this organization first.",
                None,
            ),
        ),
    )
}

/// Names an assigned key, which may belong to a scope the viewer can't list.
fn assigned_key(signing: &Signing, usage: Option<&pb::SigningKeyUsage>) -> Html {
    let Some(usage) = usage else {
        return html! { span.dim { "None" } };
    };
    let key = signing.key(&usage.signing_key_stable_id);
    let version = usage.signing_key_generation;
    html! {
        @if let Some(key) = key { (key.name) } @else { "A key you can't view" }
        small {
            "Version " (version)
            @if let Some(key) = key {
                @if version < latest(key).generation { ", replaced by version " (latest(key).generation) }
                @else if !is_active(key) { ", retired" }
            }
        }
    }
}

fn key_table(cx: &Cx, signing: &Signing) -> Html {
    let rows: Vec<Vec<Html>> = signing
        .keys
        .iter()
        .map(|key| {
            let version = latest(key);
            let uses: Vec<_> = signing
                .uses
                .iter()
                .filter(|entry| entry.relies_on(key))
                .collect();
            vec![
                html! {
                    (key.name)
                    small { (signing.owner(key)) ", version " (version.generation) }
                },
                html! {
                    @if version.state == ACTIVE { (ui::badge(Tone::Good, "Active")) small { "Added " (ui::time(version.created_at)) } }
                    @else { (ui::badge(Tone::Quiet, "Retired")) small { "Retired " (ui::time(version.retired_at)) } }
                },
                html! {
                    @if uses.is_empty() { span.dim { "Nothing here" } }
                    @for entry in &uses { div { (entry.label) } }
                },
                html! {
                    (ui::hash(&version.public_key_fingerprint))
                    details {
                        summary { "Public key" }
                        (ui::copyable(&public_line(cx, key)))
                        p.dim { (version.algorithm.to_uppercase()) ", private key held outside the Hub" }
                        p.dim { "Record version " (key.resource_version) ". Owned by " code { (key.scope_key) } }
                    }
                },
                html! {
                    @if version.state == ACTIVE {
                        @let subject = [("scope", key.scope_key.as_str()), ("name", key.name.as_str())];
                        a href=(cx.action_href_with("signing-rotate", &subject)) { "Replace" span.sr-only { " " (key.name) } }
                        " "
                        a href=(cx.action_href_with("signing-retire", &subject)) { "Retire" span.sr-only { " " (key.name) } }
                    }
                },
            ]
        })
        .collect();
    ui::table(
        "Signing keys",
        &["Key", "Status", "Verifies", "Fingerprint", "Actions"],
        &rows,
        ui::empty(
            "No signing keys yet",
            "Create a key pair on the machine that signs, then add its public half here.",
            Some(ui::button("Add a key", &cx.action_href("signing-enroll"))),
        ),
    )
}

/// Writes the public key the way its users expect it: cache clients paste it
/// into Nix's `trusted-public-keys`, everyone else uses the AOS form.
pub(super) fn public_line(cx: &Cx, key: &pb::SigningKey) -> String {
    let encoded = latest(key).public_key;
    if matches!(cx.route.scope, ConsoleScope::Cache { .. })
        && let Ok(line) = aos_hub_model::nix_sign::nix_public_key_from_raw(&key.name, &encoded)
    {
        return line;
    }
    format!("{}:Ed25519:{encoded}", key.name)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(state: &str) -> Use {
        Use {
            consumer: channel_consumer("registry:1", "stable"),
            purpose: "channel_frontier",
            label: "The stable channel".into(),
            usage: Some(pb::SigningKeyUsage {
                signing_key_stable_id: "key".into(),
                state: state.into(),
                ..Default::default()
            }),
        }
    }

    #[test]
    fn a_channel_is_identified_by_registry_and_name() {
        // The service parses exactly this shape and rejects a bare registry.
        assert_eq!(
            entry(ACTIVE).id(),
            "channel_frontier|channel:registry:1:stable"
        );
    }

    #[test]
    fn a_detached_assignment_no_longer_relies_on_its_key() {
        let key = pb::SigningKey {
            stable_id: "key".into(),
            ..Default::default()
        };
        assert!(entry(ACTIVE).relies_on(&key));
        assert!(!entry("detached").relies_on(&key));
    }
}
