//! Binary cache pages: how to use a cache and what it holds.

use aos_hub_api::CacheClosureNode;
use aos_hub_db::db::{BinaryCache, CacheGcPolicyRecord, CacheObjectRecord, CacheUsage};
use aos_hub_model::clock::Instant;
use maud::{Html, html};

use super::chrome::{command, crumb, document, hash, hash_link};
use crate::web::console::manage::ui;
use crate::web::console_render::{SessionIndicator, StateLine, urlencode};
use crate::web::render::human_size;

/// Renders a cache's page: setup first, then its settings and usage.
#[allow(clippy::too_many_arguments)]
pub fn cache_home(
    cache: &BinaryCache,
    usage: &CacheUsage,
    policy: Option<&CacheGcPolicyRecord>,
    subscription_count: usize,
    root_count: usize,
    cache_url: &str,
    pubkey: Option<&str>,
    started: Instant,
    session: &SessionIndicator,
) -> String {
    let slug = &cache.slug;
    let body = html! {
        h1 { "Cache " (cache.name) }
        p.lede { "A binary cache holds prebuilt packages, so machines download them instead of building them." }

        h2 { "Use this cache" }
        p { "Add this to " code { "nix.conf" } " on each machine that should use it:" }
        (command("Nix configuration", &nix_configuration(cache_url, pubkey)))
        @if pubkey.is_some() {
            p.dim { "The key lets Nix check that this cache signed what you download." }
        } @else {
            p.dim { "This cache does not sign its packages, so Nix accepts only packages that carry a signature you already trust." }
        }

        h2 { "Contents" }
        p { (human_size(stored_size(usage.used_bytes))) " across " (usage.object_count) " objects" }
        p { a href=(format!("/{slug}/-/objects")) { "Browse objects →" } }
        (ui::facts(&[
            ("Who can use it", html! { (ui::humanize(&cache.visibility)) }),
            ("Priority", html! { (cache.priority) span.dim { " · Nix tries lower numbers first" } }),
            ("Compression", html! { (cache.compression) }),
            ("Signed", html! { (if pubkey.is_some() { "Yes" } else { "No" }) }),
            ("Mass queries", html! {
                (if cache.want_mass_query { "Allowed" } else { "Not allowed" })
                span.dim { " · whether Nix may ask about many packages at once" }
            }),
            ("Cleanup", html! {
                (if policy.is_some() { "Follows a cleanup policy" } else { "Nothing is removed because of age" })
                span.dim {
                    " · " (subscription_count) " registry subscriptions and " (root_count)
                    " manual pins protect packages"
                }
            }),
        ]))
    };
    document(
        &format!("cache {slug}"),
        &[crumb(slug)],
        body,
        &StateLine::timed(started),
        session,
    )
}

fn nix_configuration(cache_url: &str, pubkey: Option<&str>) -> String {
    let mut lines = vec![format!(
        "extra-substituters = {}",
        cache_url.trim_end_matches('/')
    )];
    if let Some(key) = pubkey {
        lines.push(format!("extra-trusted-public-keys = {key}"));
    }
    lines.join("\n")
}

/// Converts a stored signed byte count, reading corrupt negatives as zero.
fn stored_size(bytes: i64) -> u64 {
    u64::try_from(bytes).unwrap_or_default()
}

/// Renders a cache's objects, optionally narrowed by `query`.
pub fn cache_objects(
    cache: &BinaryCache,
    objects: &[CacheObjectRecord],
    query: Option<&str>,
    started: Instant,
    session: &SessionIndicator,
) -> String {
    let slug = &cache.slug;
    let path = format!("/{slug}/-/objects");
    let body = html! {
        h1 { "Objects · " (cache.name) }
        form.public-search method="get" action=(path) role="search" {
            label {
                span.visually-hidden { "Search objects" }
                input type="search" name="q" value=(query.unwrap_or("")) placeholder="Name, hash, or deriver";
            }
            " " button type="submit" { "Search" }
        }
        @match (objects.is_empty(), query) {
            (true, Some(_)) => (ui::empty(
                "No objects match",
                "Search by package name, or by the hash at the start of a store path.",
                Some(html! { a href=(path) { "Show all objects" } }),
            )),
            (true, None) => (ui::empty(
                "This cache is empty",
                "Packages appear here after someone pushes them to the cache.",
                None,
            )),
            (false, _) => (object_table(slug, objects)),
        }
    };
    document(
        &format!("objects · {slug}"),
        &[(format!("/{slug}/"), slug.clone()), crumb("Objects")],
        body,
        &StateLine::timed(started),
        session,
    )
}

fn object_table(slug: &str, objects: &[CacheObjectRecord]) -> Html {
    html! {
        div.table-scroll role="region" aria-label="Cache objects" tabindex="0" {
            table data-live-list data-live-noun="objects" {
                thead { tr {
                    th scope="col" { "Store path" }
                    th scope="col" { "Compression" }
                    th scope="col" { "Size" }
                } }
                tbody { @for object in objects {
                    tr {
                        td { a href=(format!("/{slug}/-/objects/{}", object.store_hash)) { (object.store_name) } }
                        td { (object.compression) }
                        td { (human_size(stored_size(object.file_size))) }
                    }
                } }
            }
        }
    }
}

/// Renders one object's metadata and the objects it refers to directly.
pub fn cache_object(
    cache: &BinaryCache,
    object: &CacheObjectRecord,
    started: Instant,
    session: &SessionIndicator,
) -> String {
    let slug = &cache.slug;
    let mut facts = vec![
        (
            "Download size",
            html! { (human_size(stored_size(object.file_size))) " · " (object.compression) },
        ),
        (
            "Unpacked size",
            html! { (human_size(stored_size(object.nar_size))) },
        ),
        ("Published", ui::time(object.published_at)),
        ("Store hash", hash(&object.store_hash)),
        ("NAR hash", hash(&object.nar_hash)),
        ("File hash", hash(&object.file_hash)),
        ("NAR path", html! { code { (object.nar_url) } }),
    ];
    if let Some(deriver) = &object.deriver {
        facts.push(("Built from", html! { code { (deriver) } }));
    }
    facts.push((
        "Signature",
        html! {
            @match &object.signature {
                Some(signature) => code { (signature) },
                None => span.dim { "Not signed" },
            }
        },
    ));

    let body = html! {
        h1 { (object.store_name) }
        (ui::facts(&facts))
        h2 { "Direct references" }
        p.dim { "Other store paths this one needs at run time." }
        @if object.references.is_empty() {
            p { "None. This object stands alone." }
        } @else {
            ul.deps { @for reference in &object.references {
                li { a href=(format!("/{slug}/-/objects/{reference}")) { code { (reference) } } }
            } }
        }
        p {
            a href=(format!("/{slug}/-/closure/{}", urlencode(&object.store_hash))) { "Everything it needs, directly or not →" }
        }
    };
    document(
        &format!("{} · {slug}", object.store_name),
        &[
            (format!("/{slug}/"), slug.clone()),
            (format!("/{slug}/-/objects"), "Objects".into()),
            crumb(&object.store_name),
        ],
        body,
        &StateLine::timed(started),
        session,
    )
}

/// Renders everything an object needs, marking paths this cache lacks.
pub fn cache_closure(
    cache: &BinaryCache,
    root_hash: &str,
    nodes: &[CacheClosureNode],
    total_size: i64,
    started: Instant,
    session: &SessionIndicator,
) -> String {
    let slug = &cache.slug;
    let missing = nodes.iter().filter(|node| !node.present).count();
    let body = html! {
        h1 { "Closure of " (hash(root_hash)) }
        p.lede { "The object and everything it needs to run." }
        p { (nodes.len()) " paths · " (human_size(stored_size(total_size))) " to download" }
        @if missing > 0 {
            p.warn { (missing) " of them are not in this cache. Machines must get those elsewhere." }
        }
        div.table-scroll role="region" aria-label="Closure" tabindex="0" {
            table {
                thead { tr {
                    th scope="col" { "Store hash" }
                    th scope="col" { "Name" }
                    th scope="col" { "Size" }
                } }
                tbody { @for node in nodes {
                    tr {
                        @if node.present {
                            td { (hash_link(&node.store_hash, &format!("/{slug}/-/objects/{}", node.store_hash))) }
                            td { (node.store_name) }
                            td { (human_size(node.file_size)) }
                        } @else {
                            td { (hash(&node.store_hash)) }
                            td { (node.store_name) }
                            td.dim { "missing" }
                        }
                    }
                } }
            }
        }
    };
    document(
        &format!("closure · {slug}"),
        &[
            (format!("/{slug}/"), slug.clone()),
            (format!("/{slug}/-/objects"), "Objects".into()),
            crumb("Closure"),
        ],
        body,
        &StateLine::timed(started),
        session,
    )
}

#[cfg(test)]
mod tests {
    use super::super::fixtures::anon;
    use super::*;

    #[test]
    fn cache_object_omits_dead_nar_explorer_link() {
        let cache = BinaryCache {
            id: 1,
            stable_id: "cache:01900000-0000-7000-8000-000000000001".into(),
            scope_key: "cache:01900000-0000-7000-8000-000000000001".into(),
            owner_scope_key: "instance".into(),
            org_id: None,
            slug: "acme-cache".into(),
            name: "Acme Cache".into(),
            visibility: "public".into(),
            priority: 40,
            compression: "zstd".into(),
            want_mass_query: true,
            resource_version: 1,
            created_at: 1_700_000_000,
            updated_at: 1_700_000_000,
            deleted_at: None,
            purge_after: None,
        };
        let object = CacheObjectRecord {
            id: 1,
            cache_id: 1,
            store_hash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            store_name: "pkg-1.0".into(),
            narinfo_surface_object_id: 10,
            nar_surface_object_id: 11,
            nar_url: "nar/abc.nar.zst".into(),
            compression: "zstd".into(),
            nar_hash: "sha256:0000".into(),
            nar_size: 100,
            file_hash: "sha256:1111".into(),
            file_size: 80,
            deriver: None,
            signature: None,
            content_address: None,
            references: Vec::new(),
            published_at: 1_700_000_000,
            last_access_observed_at: None,
            resource_version: 1,
        };
        let html = cache_object(&cache, &object, Instant::now(), &anon());
        assert!(!html.contains("explore=1"), "{html}");
    }

    #[test]
    fn setup_names_the_key_only_for_signed_caches() {
        assert_eq!(
            nix_configuration("https://c.example/", Some("c:AAAA")),
            "extra-substituters = https://c.example\nextra-trusted-public-keys = c:AAAA"
        );
        assert!(!nix_configuration("https://c.example", None).contains("keys"));
    }
}
