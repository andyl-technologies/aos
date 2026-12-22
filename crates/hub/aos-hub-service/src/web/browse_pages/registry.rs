//! A registry's overview: setup commands, active rollouts, and signing keys.

use std::collections::BTreeSet;

use aos_hub_db::db::{ChannelSummary, IndexStatus, RegistryRecord};
use aos_hub_model::clock::Instant;
use maud::{Html, html};

use super::RegistrySetup;
use super::chrome::{command, copy_inline, document, registry_crumbs, state_line};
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
        header.page-head {
            div {
                h1 { (display_name) }
                @if let Some(description) = status.and_then(|status| status.description.as_deref()) {
                    p.lede { (description) }
                }
                @if let Some(release) = context.selected() {
                    p.registry-default-release {
                        "Default release " a href=(release_href(slug, release)) { (release) }
                    }
                }
            }
            @if manage_link {
                div.page-actions {
                    (ui::button_secondary("Manage registry", &format!("/{slug}/-/settings")))
                }
            }
        }

        @if let Some(notice) = delivery.and_then(HostDelivery::notice_html) {
            // Fixed markup chosen by delivery state.
            (Html::from_already_escaped(notice.to_string()))
        }
        @if status.is_some_and(|status| status.state == "failed") {
            (ui::note(Tone::Warn, "Last refresh failed", html! {
                p {
                    "Showing last successful index. "
                    @if manage_link { a href=(format!("/{slug}/-/settings")) { "View error" } }
                }
            }))
        }
        @if !has_keys {
            (ui::note(Tone::Warn, "Unsigned registry", html! {
                p { "No signing keys configured; releases cannot be verified." }
            }))
        }

        (get_started(setup, channels))
        (rollouts(slug, channels))
        (signing_keys(registry, roster, has_keys))

        @if let Some(readme) = readme {
            details.readme {
                summary { "About" }
                @for paragraph in readme.split("\n\n") { p { (paragraph) } }
            }
        }
    };

    document(
        display_name,
        &registry_crumbs(slug, &[]),
        body,
        &state_line(status, started),
        session,
    )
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
                p.dim {
                    "Records signing keys; " code { "apm" } " rejects unsigned releases. "
                    a href="#signing-keys" { "Verify fingerprints" } " out of band."
                }
                (command("command to add this registry", &add))
                @if let Some((channel, follow)) = &follow {
                    details {
                        summary { "Follow channel (" (channel) ")" }
                        (command("command to add this registry and follow a channel", follow))
                    }
                }
                @if let Some(add_system) = setup.add_command(true) {
                    details {
                        summary { "System-wide" }
                        p.dim { "Configures all users and system updates." }
                        (command("command to add this registry for the whole machine", &add_system))
                    }
                }
                details {
                    summary { "AOS module & Nix" }
                    @if let Some(stanza) = setup.module_stanza() {
                        h3 { "AOS module" }
                        (command("AOS module configuration", &stanza))
                    }
                    h3 { "nix.conf" }
                    (command("Nix cache configuration", &setup.plain_nix()))
                }
            } @else {
                p.dim { "Configure a public delivery route to generate setup commands." }
            }
        }
    }
}

fn rollouts(slug: &str, channels: &[ChannelSummary]) -> Html {
    html! {
        section.registry-rollouts {
            h2 { "Release rollouts" }
            @if channels.is_empty() {
                p.dim { "No channels published." }
            } @else {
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

/// One deduplicated key row for the public signing-keys table.
struct SigningKeyRow<'a> {
    name: &'a str,
    state: Option<&'a str>,
    fingerprint: Option<String>,
    key: Option<&'a str>,
}

/// Deduplicates Hub trust anchors and roster keys by SHA-256 fingerprint.
fn collect_signing_keys<'a>(
    registry: &'a RegistryRecord,
    roster: &'a [(String, String, String)],
) -> Vec<SigningKeyRow<'a>> {
    let mut rows = Vec::new();
    let mut seen = BTreeSet::new();

    for key in &registry.trust_keys {
        let (name, blob) = key_name_and_blob(key);
        let fingerprint = key_fingerprint(blob);
        if seen.insert(fingerprint.clone()) {
            rows.push(SigningKeyRow {
                name,
                state: None,
                fingerprint: Some(fingerprint),
                key: Some(key.as_str()),
            });
        }
    }

    for (id, key, state) in roster {
        if key.is_empty() {
            rows.push(SigningKeyRow {
                name: id.as_str(),
                state: Some(state.as_str()),
                fingerprint: None,
                key: None,
            });
            continue;
        }
        let (_, blob) = key_name_and_blob(key);
        let fingerprint = key_fingerprint(blob);
        if seen.insert(fingerprint.clone()) {
            rows.push(SigningKeyRow {
                name: id.as_str(),
                state: Some(state.as_str()),
                fingerprint: Some(fingerprint),
                key: Some(key.as_str()),
            });
        }
    }

    rows
}

/// Lists the deduplicated signing keys with full fingerprints and copy controls.
fn signing_keys(
    registry: &RegistryRecord,
    roster: &[(String, String, String)],
    has_keys: bool,
) -> Html {
    let rows = collect_signing_keys(registry, roster);
    html! {
        section #signing-keys {
            h2 { "Signing keys" }
            @if has_keys {
                div.table-scroll role="region" aria-label="Signing keys" tabindex="0" {
                    table {
                        thead { tr {
                            th scope="col" { "Key" }
                            th scope="col" { "Fingerprint" }
                            th scope="col" { "Public key" }
                        } }
                        tbody {
                            @for row in &rows {
                                tr {
                                    td {
                                        (row.name)
                                        @if let Some(state) = row.state { " " (ui::status(state)) }
                                    }
                                    @match (&row.fingerprint, row.key) {
                                        (Some(fingerprint), Some(key)) => {
                                            td { (copy_inline(fingerprint, "Copy fingerprint")) }
                                            td { (copy_inline(key, "Copy full trust key")) }
                                        }
                                        _ => {
                                            td { span.dim { "Unpublished" } }
                                            td { span.dim { "Unpublished" } }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            } @else {
                p.dim { "No signing keys configured." }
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
        assert!(!html.contains("not yet validated"));
        assert!(!html.contains("/demo/-/health"));
        assert!(html.contains("aria-label=\"Copy full trust key\""));
        assert!(html.contains("aria-label=\"Copy fingerprint\""));
        assert!(!html.contains("class=\"content-cards\""));
        assert!(!html.contains("class=\"hash-tooltip\""));
        assert!(!html.contains("class=\"cache-url\""));
    }

    #[tokio::test]
    async fn registry_home_deduplicates_signing_keys_by_fingerprint() {
        let registry = registry();
        let setup = setup(&registry, "https://cdn.example/demo", &[]);
        let duplicate_key = registry.trust_keys[0].clone();
        let (_, blob) = key_name_and_blob(&duplicate_key);
        let expected_fp = key_fingerprint(blob);

        let html = registry_home(
            &registry,
            None,
            &[],
            &[("demo-maintainer".into(), duplicate_key, "active".into())],
            &setup,
            &release_context("1.0.0"),
            true,
            Instant::now(),
            &anon(),
            None,
        );

        assert_eq!(
            html.matches(&format!("<code>{expected_fp}</code>")).count(),
            1,
            "duplicate fingerprint must appear only once: {html}"
        );
        assert!(html.contains("Manage registry"));
        assert!(!html.contains("Trusted by this Hub"));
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
