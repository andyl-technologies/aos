//! A registry's overview: what it is, how to use it, and what is rolling out.

use aos_hub_db::db::{ChannelSummary, IndexStatus, RegistryRecord};
use aos_hub_model::clock::Instant;
use maud::{Html, html};

use super::RegistrySetup;
use super::chrome::{command, document, hash, registry_crumbs, state_line, trust_key};
use super::setup::key_name_and_blob;
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console_render::{SessionIndicator, urlencode};
use crate::web::host_delivery::HostDelivery;
use crate::web::release_browse::{ReleaseContext, release_href};
use crate::web::release_pages::rollout_distribution;
use crate::web::render::key_fingerprint;

/// Renders registry identity, client setup, rollouts, and signing keys.
///
/// `roster` lists the maintainers' `(id, key, status)` entries. `delivery` is
/// the registry's status on the requested host, when known: a registry that
/// host does not deliver gets a notice, while the rest of the page still
/// describes what was published.
#[allow(clippy::too_many_arguments)]
pub fn registry_home(
    registry: &RegistryRecord,
    status: Option<&IndexStatus>,
    channels: &[ChannelSummary],
    roster: &[(String, String, String)],
    setup: &RegistrySetup,
    context: &ReleaseContext,
    manage_link: bool,
    started: Instant,
    session: &SessionIndicator,
    delivery: Option<HostDelivery>,
) -> String {
    let slug = &registry.slug;
    let display_name = status
        .and_then(|status| status.name.as_deref())
        .unwrap_or(slug);
    let readme = status
        .and_then(|status| status.readme.as_deref())
        .filter(|readme| !readme.trim().is_empty());
    let has_keys = !registry.trust_keys.is_empty() || !roster.is_empty();

    let body = html! {
        (context.nav(slug, "overview"))
        header.public-head {
            h1 { (display_name) }
            @if let Some(description) = status.and_then(|status| status.description.as_deref()) {
                p.lede { (description) }
            }
            @if let Some(release) = context.selected() {
                p.registry-default-release {
                    "Default release " a href=(release_href(slug, release)) { (release) }
                }
            }
            @if manage_link {
                p { a href=(format!("/{slug}/-/settings")) { "Manage registry →" } }
            }
        }

        @if let Some(notice) = delivery.and_then(HostDelivery::notice_html) {
            // Fixed markup chosen by delivery state.
            (Html::from_already_escaped(notice.to_string()))
        }
        @if status.is_some_and(|status| status.state == "failed") {
            (ui::note(Tone::Warn, "The last refresh failed", html! {
                p {
                    "You are seeing the contents from the last successful refresh. "
                    a href=(format!("/{slug}/-/health")) { "See registry health" }
                }
            }))
        }
        @if !has_keys {
            (ui::note(Tone::Warn, "Nothing here is verified", html! {
                p { "This registry has no signing keys on record, so the Hub cannot tell who published its contents." }
            }))
        }

        (contents(slug, context.query_value()))
        (get_started(setup, channels))
        (rollouts(slug, channels))

        @if let Some(readme) = readme {
            details.readme {
                summary { "About this registry" }
                @for paragraph in readme.split("\n\n") { p { (paragraph) } }
            }
        }
        (signing_keys(registry, roster, has_keys))
    };

    document(
        display_name,
        &registry_crumbs(slug, &[]),
        body,
        &state_line(status, started),
        session,
    )
}

/// Links to each kind of content, saying what it is for.
fn contents(slug: &str, release: Option<&str>) -> Html {
    let query = release
        .map(|release| format!("?release={}", urlencode(release)))
        .unwrap_or_default();
    let kinds = [
        ("packages", "Packages", "Software to install on a machine"),
        (
            "images",
            "System images",
            "Disks that boot a complete AOS system",
        ),
        (
            "containers",
            "Containers",
            "Images for Docker, Podman, or Kubernetes",
        ),
        (
            "docs",
            "Configuration docs",
            "Options and operations packages offer",
        ),
    ];
    html! {
        ul.content-cards aria-label="Registry contents" {
            @for (path, name, about) in kinds {
                li { a href=(format!("/{slug}/-/{path}{query}")) { strong { (name) } span { (about) } } }
            }
        }
    }
}

/// Renders client setup, from the shortest command to declarative config.
fn get_started(setup: &RegistrySetup, channels: &[ChannelSummary]) -> Html {
    // Offer the stable channel by convention, or else the first one listed.
    let channel = channels
        .iter()
        .find(|channel| channel.name == "stable")
        .or_else(|| channels.first());
    let follow =
        channel.and_then(|channel| Some((&channel.name, setup.channel_command(&channel.name)?)));

    html! {
        section.registry-setup {
            h2 { "Get started" }
            @if let Some(add) = setup.add_command(false) {
                ol.steps {
                    li {
                        h3 { "Add this registry" }
                        p {
                            "Run this once. It also records the registry's signing keys, and "
                            code { "apm" } " refuses anything those keys did not sign. "
                            a href="#signing-keys" { "Check the keys first" } "."
                        }
                        (command("command to add this registry", &add))
                    }
                    li {
                        h3 { "Find a package" }
                        p { "Replace " code { "NAME" } " with what you are looking for." }
                        (command("search command", &setup.search_command()))
                    }
                }
                @if let Some((channel, follow)) = &follow {
                    details {
                        summary { "Follow a channel" }
                        p {
                            "Use this instead of the first command to receive updates as " code { (channel) }
                            " rolls them out."
                        }
                        (command("command to add this registry and follow a channel", follow))
                    }
                }
                @if let Some(add_system) = setup.add_command(true) {
                    details {
                        summary { "Set up a whole machine" }
                        p {
                            "The command above configures only your account. This one makes the registry "
                            "available to every user and to system updates."
                        }
                        (command("command to add this registry for the whole machine", &add_system))
                    }
                }
                details {
                    summary { "AOS module and Nix configuration" }
                    @if let Some(stanza) = setup.module_stanza() {
                        h3 { "AOS module" }
                        p { "Declares the registry in a machine's AOS configuration." }
                        (command("AOS module configuration", &stanza))
                    }
                    h3 { "Nix cache configuration" }
                    p { "Lets plain Nix download prebuilt packages from here. Add it to " code { "nix.conf" } "." }
                    (command("Nix cache configuration", &setup.plain_nix()))
                }
            } @else {
                p.dim {
                    "Setup commands appear here once the registry has a public address to download from."
                }
            }
        }
    }
}

fn rollouts(slug: &str, channels: &[ChannelSummary]) -> Html {
    html! {
        section.registry-rollouts {
            h2 { "Release rollouts" }
            @if channels.is_empty() {
                p.dim {
                    "No channels have been published yet. A channel lets machines follow a stream of releases, such as "
                    code { "stable" } ", instead of one version."
                }
            } @else {
                p.dim {
                    "Machines that follow a channel receive its releases gradually. The bars show the share of machines each release goes to."
                }
                div.table-scroll role="region" aria-label="Release rollouts" tabindex="0" {
                    table {
                        thead { tr { th scope="col" { "Channel" } th scope="col" { "Releases" } } }
                        tbody {
                            @for channel in channels {
                                tr {
                                    td { a href=(format!("/{slug}/-/channels/{}", urlencode(&channel.name))) { (channel.name) } }
                                    td { (rollout_distribution(slug, channel)) }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Lists the keys that vouch for this registry and how to check them.
fn signing_keys(
    registry: &RegistryRecord,
    roster: &[(String, String, String)],
    has_keys: bool,
) -> Html {
    html! {
        section #signing-keys {
            h2 { "Signing keys" }
            @if has_keys {
                p {
                    "Releases are signed with these keys. Before you add the registry, compare a fingerprint "
                    "with one its maintainers gave you some other way, such as their own website or in person. "
                    "This page alone cannot prove a key is genuine: whoever controls the Hub could change both."
                }
                div.table-scroll role="region" aria-label="Signing keys" tabindex="0" {
                    table {
                        thead { tr {
                            th scope="col" { "Key" }
                            th scope="col" { "Role" }
                            th scope="col" { "Fingerprint" }
                            th scope="col" { "Full key" }
                        } }
                        tbody {
                            @for key in &registry.trust_keys {
                                @let (name, blob) = key_name_and_blob(key);
                                tr {
                                    td { (name) }
                                    td { "Trusted by this Hub" }
                                    td { (hash(&key_fingerprint(blob))) }
                                    td { (trust_key(key)) }
                                }
                            }
                            @for (id, key, state) in roster {
                                tr {
                                    td { (id) }
                                    td { "Maintainer " (ui::status(state)) }
                                    @if key.is_empty() {
                                        td { span.dim { "Not published" } }
                                        td { span.dim { "Not published" } }
                                    } @else {
                                        @let (_, blob) = key_name_and_blob(key);
                                        td { (hash(&key_fingerprint(blob))) }
                                        td { (trust_key(key)) }
                                    }
                                }
                            }
                        }
                    }
                }
            } @else {
                p.dim { "No trust anchors or roster keys are configured." }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::fixtures::{anon, registry, release_context, setup};
    use super::*;

    #[tokio::test]
    async fn registry_home_escapes_and_links() {
        let registry = registry();
        let caches = [("https://cache.example".into(), 40)];
        let cache_key = "demo-cache:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let setup = setup(&registry, "http://127.0.0.1:8420/demo", &caches)
            .with_nix_cache_public_keys(vec![cache_key.into()]);
        let html = registry_home(
            &registry,
            None,
            &[],
            &[("alice".into(), "demo:Ed25519:<k>".into(), "active".into())],
            &setup,
            &release_context("1.0.0"),
            false,
            Instant::now(),
            &anon(),
            None,
        );
        assert!(html.find("<h2>Get started").unwrap() < html.find("Signing keys").unwrap());
        assert!(!html.contains("<summary>Binary cache health and diagnostics</summary>"));
        assert!(html.contains("&lt;k&gt;"));
        assert!(html.contains(
            "apm registry add http://127.0.0.1:8420/demo/ --name demo --trust-key demo:Ed25519:AAAA"
        ));
        assert!(!html.contains("<k>"));
        // Fingerprints, the module stanza, and the plain-Nix snippet.
        assert!(html.contains("SHA256:"));
        assert!(html.contains("aos.apm.registries.&quot;demo&quot;"));
        assert!(html.contains("trustKeys"));
        // One canonical registry URL serves Git, AOS, and stock-Nix clients;
        // physical cache routes remain visible in the signed topology table.
        assert!(html.contains("substituters = http://127.0.0.1:8420/demo"));
        assert!(
            html.contains(&format!("trusted-public-keys = {cache_key}")),
            "{html}"
        );
        assert!(html.contains("--trust-key demo:Ed25519:AAAA"));
        // Unvalidated caches say so; the health page is linked.
        assert!(!html.contains("not yet validated"));
        assert!(html.contains("/demo/-/health"));
        assert!(html.contains("aria-label=\"Copy full trust key\""));
        assert!(!html.contains("class=\"cache-url\""));
    }

    #[tokio::test]
    async fn registry_home_uses_signed_identity_and_all_bootstrap_keys() {
        let mut registry = registry();
        registry.slug = "andyl/main".into();
        registry.trust_keys = vec![
            "andyl-main:Ed25519:AAAA".into(),
            "andyl-main:Ed25519:BBBB".into(),
        ];

        let setup = setup(&registry, "https://cdn.example/andyl/main", &[]);
        let html = registry_home(
            &registry,
            None,
            &[],
            &[],
            &setup,
            &release_context("1.0.0"),
            false,
            Instant::now(),
            &anon(),
            None,
        );

        assert!(html.contains(
            "apm registry add https://cdn.example/andyl/main/ --name andyl-main \
             --trust-key andyl-main:Ed25519:AAAA"
        ));
        assert!(html.contains("--trust-key andyl-main:Ed25519:BBBB"));
        assert!(html.contains("aos.apm.registries.&quot;andyl-main&quot;"));
        assert!(html.contains("andyl-main:Ed25519:BBBB"));
    }
}
