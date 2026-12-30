//! Channel pages: which release each share of machines receives.
//!
//! A channel divides machines into 256 fixed buckets and points every bucket at
//! a release. Moving buckets over a few at a time is how a rollout happens.

use std::collections::BTreeMap;

use aos_hub_db::db::{ChannelSummary, IndexStatus, RegistryRecord};
use aos_hub_model::clock::Instant;
use maud::{Html, html};

use super::LIST_PER_PAGE;
use super::chrome::{
    crumb, document, pager_nav, registry_crumbs, registry_nav_at_release, state_line,
};
use crate::web::console::manage::ui;
use crate::web::console_render::{Pager, SessionIndicator, urlencode};
use crate::web::release_browse::{normalize_release_semver, release_href};
use crate::web::release_pages::{
    ROLLOUT_PALETTE, percentage, rollout_distribution, rollout_shares,
};

/// Buckets in every channel.
const BUCKETS: usize = 256;

/// Renders the list of channels.
pub fn channels_index(
    registry: &RegistryRecord,
    status: Option<&IndexStatus>,
    channels: &[ChannelSummary],
    page_number: usize,
    started: Instant,
    session: &SessionIndicator,
) -> String {
    let slug = &registry.slug;
    let pager = Pager::new(page_number, LIST_PER_PAGE, channels.len());

    let body = html! {
        (registry_nav_at_release(slug, "channels", None))
        h1 { "Channels" }
        @if channels.is_empty() {
            (ui::empty(
                "No channels are published yet",
                Some(html! {
                    a href=(format!("/{slug}/-/releases")) { "Browse releases" } " · "
                    a href=(format!("/{slug}/-/images")) { "View system images" }
                }),
            ))
        } @else {
            div.table-scroll role="region" aria-label="Channels" tabindex="0" {
                table {
                    thead { tr {
                        th scope="col" { "Channel" }
                        th scope="col" { "Newest release" }
                        th scope="col" { "Rollout" }
                    } }
                    tbody { @for channel in pager.slice(channels) {
                        tr {
                            td { a href=(format!("/{slug}/-/channels/{}", urlencode(&channel.name))) { (channel.name) } }
                            td { (release_link(slug, channel.frontier.as_deref())) }
                            td { (rollout_distribution(slug, channel)) }
                        }
                    } }
                }
            }
            (pager_nav(pager, &format!("/{slug}/-/channels"), ""))
        }
    };

    document(
        &format!("{slug} channels"),
        &registry_crumbs(slug, &[crumb("Channels")]),
        body,
        &state_line(status, started),
        session,
    )
}

/// Renders one channel: its releases, a bucket lookup, and the bucket map.
///
/// `floor` is the oldest release the channel still allows. `bucket_query` is
/// the raw `?bucket=` text.
pub fn channel_page(
    registry: &RegistryRecord,
    status: Option<&IndexStatus>,
    channel: &ChannelSummary,
    floor: Option<&str>,
    bucket_query: Option<&str>,
    started: Instant,
    session: &SessionIndicator,
) -> String {
    let slug = &registry.slug;
    let assigned = channel.partitions.iter().flatten().count();

    let body = html! {
        (registry_nav_at_release(slug, "channels", None))
        h1 { "Channel " (channel.name) }
        (channel_facts(slug, channel, floor, assigned))

        @if assigned == 0 {
            p {
                "No release is assigned to this channel yet, so machines following it stay where they are. "
                a href=(format!("/{slug}/-/releases")) { "Browse signed releases" } " or "
                a href=(format!("/{slug}/-/images")) { "available images" } "."
            }
        } @else {
            section {
                h2 { "Rollout" }
                p.dim { (rollout_sentence(channel, assigned)) }
                (rollout_distribution(slug, channel))
            }
        }

        (bucket_lookup(slug, channel, bucket_query))
        (bucket_map(channel, bucket_query.and_then(parse_bucket)))
    };

    document(
        &format!("{} channel", channel.name),
        &registry_crumbs(
            slug,
            &[
                (format!("/{slug}/-/channels"), "Channels".into()),
                crumb(&channel.name),
            ],
        ),
        body,
        &state_line(status, started),
        session,
    )
}

fn release_link(slug: &str, release: Option<&str>) -> Html {
    html! {
        @match release.map(normalize_release_semver) {
            Some(release) => a href=(release_href(slug, release)) { (release) },
            None => span.dim { "None" },
        }
    }
}

fn channel_facts(
    slug: &str,
    channel: &ChannelSummary,
    floor: Option<&str>,
    assigned: usize,
) -> Html {
    html! {
        div.channel-facts {
            div.channel-fact {
                span { "Target release" }
                strong { (release_link(slug, channel.frontier.as_deref())) }
                @if let Some(release) = channel.frontier.as_deref().map(normalize_release_semver) {
                    a.dim href=(format!("/{slug}/-/images?release={}", urlencode(release))) { "images" }
                }
            }
            div.channel-fact {
                span { "Minimum allowed release" }
                strong { (release_link(slug, floor)) }
            }
            div.channel-fact {
                span { "Buckets assigned" }
                strong { (percentage(assigned)) "%" }
                small.dim { (assigned) " of 256" }
            }
        }
    }
}

/// Says in words how far the newest release has rolled out.
fn rollout_sentence(channel: &ChannelSummary, assigned: usize) -> String {
    let Some(target) = channel.frontier.as_deref().map(normalize_release_semver) else {
        return "Each bucket holds about 1 in 256 of the machines that follow this channel."
            .to_string();
    };
    let on_target = channel
        .partitions
        .iter()
        .flatten()
        .filter(|release| normalize_release_semver(release) == target)
        .count();
    if on_target == BUCKETS {
        format!("Every machine on this channel receives {target}.")
    } else if on_target == assigned {
        format!(
            "{}% of machines receive {target}. The rest have no release assigned.",
            percentage(on_target)
        )
    } else {
        format!(
            "{target} is rolling out: {}% of machines receive it so far, and the others stay on an earlier release.",
            percentage(on_target)
        )
    }
}

/// Renders the form that answers which release one machine receives.
fn bucket_lookup(slug: &str, channel: &ChannelSummary, query: Option<&str>) -> Html {
    html! {
        section.bucket-lookup {
            h2 { "Host bucket lookup" }
            form.bucket-form method="get" {
                label {
                    "Bucket "
                    input name="bucket" value=(query.unwrap_or("")) size="6" placeholder="0x1A"
                        autocomplete="off" aria-describedby="bucket-help";
                }
                " " button { "Look up release" }
            }
            p.dim.bucket-help #bucket-help {
                "Read " code { "bucket" } " under " code { "[registry.state]" }
                " in " code { "registries.d" } " (0–255 or 0x00–0xFF)."
            }
            @if let Some(raw) = query { (lookup_result(slug, channel, raw)) }
        }
    }
}

fn lookup_result(slug: &str, channel: &ChannelSummary, raw: &str) -> Html {
    let Some(bucket) = parse_bucket(raw) else {
        return html! {
            p.bad role="alert" {
                "\"" (raw) "\" is an unrecognized bucket. Enter 0–255 or 0x00–0xFF."
            }
        };
    };
    html! {
        p.bucket-result role="status" {
            "bucket " strong { (format!("0x{bucket:02X}")) } " (" (bucket) ") → "
            @match assignment(channel, usize::from(bucket)) {
                Some(release) => {
                    "release " strong { (release_link(slug, Some(release))) } " · "
                    a href=(format!("/{slug}/-/images?release={}", urlencode(release))) { "images" }
                },
                None => span.dim { "unassigned" },
            }
        }
    }
}

/// Renders all buckets in order, colored by release, collapsed by default.
fn bucket_map(channel: &ChannelSummary, hit: Option<u8>) -> Html {
    // Colors follow the rollout bar's order, so the bar's labels are the legend.
    let color: BTreeMap<&str, usize> = rollout_shares(channel)
        .into_iter()
        .enumerate()
        .filter_map(|(index, (release, _))| Some((release?, index % ROLLOUT_PALETTE)))
        .collect();

    html! {
        details.bucket-map open[hit.is_some()] {
            summary { "Show 256-bucket map" }
            div.partition-grid role="img" aria-label="256 rollout buckets coloured by release" {
                @for bucket in 0..BUCKETS {
                    @let release = assignment(channel, bucket);
                    @let class = release
                        .and_then(|release| color.get(release))
                        .map_or_else(|| "unassigned".to_string(), |index| format!("r{index}"));
                    @let is_hit = hit.is_some_and(|hit| usize::from(hit) == bucket);
                    span.(class).hit[is_hit]
                        title=(format!("bucket 0x{bucket:02X} ({bucket}) → {}", release.unwrap_or("unassigned"))) {}
                }
            }
        }
    }
}

/// Returns the release assigned to `bucket`, tolerating incomplete channels.
fn assignment(channel: &ChannelSummary, bucket: usize) -> Option<&str> {
    channel
        .partitions
        .get(bucket)?
        .as_deref()
        .map(normalize_release_semver)
}

/// Parses a bucket from decimal, or else from hexadecimal with optional `0x`.
fn parse_bucket(text: &str) -> Option<u8> {
    let text = text.trim();
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        return u8::from_str_radix(hex, 16).ok();
    }
    text.parse::<u8>()
        .ok()
        .or_else(|| u8::from_str_radix(text, 16).ok())
}

#[cfg(test)]
mod tests {
    use super::super::fixtures::{anon, registry};
    use super::*;

    #[test]
    fn empty_channels_offer_release_and_image_actions() {
        let index = channels_index(&registry(), None, &[], 1, Instant::now(), &anon());
        assert!(index.contains("No channels are published yet"));
        assert!(index.contains("href=\"/demo/-/releases\""));
        assert!(index.contains("href=\"/demo/-/images\""));
        let channel = ChannelSummary {
            name: "stable".into(),
            frontier: None,
            partitions: vec![None; 256],
        };
        let html = channel_page(
            &registry(),
            None,
            &channel,
            None,
            None,
            Instant::now(),
            &anon(),
        );
        assert!(html.contains("No release is assigned to this channel yet"));
        assert!(html.contains("[registry.state]") && html.contains("name=\"bucket\""));
        assert!(html.contains("Look up release"));
        assert_eq!(
            html.matches("class=\"unassigned\" title=\"bucket").count(),
            256
        );
    }

    #[tokio::test]
    async fn channel_grid_is_16_by_16() {
        let channel = ChannelSummary {
            name: "stable".into(),
            frontier: Some("1.2.0".into()),
            partitions: {
                let mut p = vec![Some("1.1.0".to_string()); 256];
                for slot in p.iter_mut().take(64) {
                    *slot = Some("1.2.0".to_string());
                }
                p
            },
        };
        let html = channel_page(
            &registry(),
            None,
            &channel,
            None,
            None,
            Instant::now(),
            &anon(),
        );
        let grid = html
            .split("class=\"partition-grid\"")
            .nth(1)
            .unwrap()
            .split("</div>")
            .next()
            .unwrap();
        assert_eq!(grid.matches("</span>").count(), 256);
        // The frontier is the newest release, so it takes the first colour on
        // exactly its 64 buckets, and each cell names its bucket and release.
        assert_eq!(
            grid.matches("<span class=\"r0\" title=\"bucket").count(),
            64
        );
        assert_eq!(
            grid.matches("<span class=\"r1\" title=\"bucket").count(),
            192
        );
        assert!(grid.contains("title=\"bucket 0x3F (63) → 1.2.0\""));
        assert!(grid.contains("title=\"bucket 0x40 (64) → 1.1.0\""));
        assert!(html.contains(
            "<span>Target release</span><strong><a href=\"/demo/-/releases/1.2.0\">1.2.0</a></strong>"
        ));
        assert!(html.contains("/demo/-/images?release=1.2.0"));
        assert!(html.contains("<span>Buckets assigned</span><strong>100%</strong>"));
        assert!(html.contains("<span class=\"rollout-swatch r0\""));
    }

    #[tokio::test]
    async fn channel_calculator_resolves_hex_and_decimal_buckets() {
        let channel = ChannelSummary {
            name: "stable".into(),
            frontier: Some("1.2.0".into()),
            partitions: vec![Some("1.2.0".to_string()); 256],
        };
        let html = channel_page(
            &registry(),
            None,
            &channel,
            Some("1.1.0"),
            Some("0a"),
            Instant::now(),
            &anon(),
        );
        assert!(html.contains("bucket <strong>0x0A</strong> (10)"), "{html}");
        assert!(
            html.contains("release <strong><a href=\"/demo/-/releases/1.2.0\">1.2.0</a></strong>")
        );
        assert!(html.contains("class=\"r0 hit\" title=\"bucket 0x0A (10) → 1.2.0\""));
        assert!(html.contains(
            "<span>Minimum allowed release</span><strong><a href=\"/demo/-/releases/1.1.0\">1.1.0</a></strong>"
        ));

        assert_eq!(parse_bucket("10"), Some(10), "decimal wins when both parse");
        assert_eq!(parse_bucket("0x10"), Some(16));
        assert_eq!(parse_bucket("ff"), Some(255));
        assert_eq!(parse_bucket("zz"), None);
        assert_eq!(parse_bucket("256"), None);

        let html = channel_page(
            &registry(),
            None,
            &channel,
            None,
            Some("zz"),
            Instant::now(),
            &anon(),
        );
        assert!(html.contains("unrecognized bucket"));
        assert!(!html.contains("<strong class=\"hit\">"));
    }

    #[test]
    fn channel_renderers_tolerate_short_partitions_without_panicking() {
        let short = ChannelSummary {
            name: "edge".into(),
            frontier: Some("2026.9.0".into()),
            partitions: vec![Some("2026.9.0".into()), None],
        };
        let page = channel_page(
            &registry(),
            None,
            &short,
            None,
            Some("255"),
            Instant::now(),
            &anon(),
        );
        assert!(page.contains("unassigned"), "{page}");
    }

    #[test]
    fn rollout_progress_is_stated_in_words() {
        let mut channel = ChannelSummary {
            name: "stable".into(),
            frontier: Some("2.0.0".into()),
            partitions: vec![Some("2.0.0".into()); BUCKETS],
        };
        assert!(rollout_sentence(&channel, 256).starts_with("Every machine"));

        for bucket in channel.partitions.iter_mut().skip(64) {
            *bucket = Some("1.0.0".into());
        }
        assert!(rollout_sentence(&channel, 256).contains("is rolling out: 25%"));
    }

    #[test]
    fn channel_pages_normalize_prefixed_release_links_and_rollout_labels() {
        let channel = ChannelSummary {
            name: "edge".into(),
            frontier: Some("release-2026.12.0-dev.1".into()),
            partitions: vec![Some("release-2026.12.0-dev.1".into()); BUCKETS],
        };
        let index = channels_index(
            &registry(),
            None,
            std::slice::from_ref(&channel),
            1,
            Instant::now(),
            &anon(),
        );
        assert!(index.contains("href=\"/demo/-/releases/2026.12.0-dev.1\""));
        assert!(!index.contains("release-2026.12.0-dev.1"));

        let page = channel_page(
            &registry(),
            None,
            &channel,
            Some("release-2026.12.0-dev.1"),
            Some("0"),
            Instant::now(),
            &anon(),
        );
        assert!(page.contains("href=\"/demo/-/releases/2026.12.0-dev.1\""));
        assert!(page.contains("href=\"/demo/-/images?release=2026.12.0-dev.1\""));
        assert!(page.contains("Every machine on this channel receives 2026.12.0-dev.1."));
        assert!(!page.contains("release-2026.12.0-dev.1"));
    }
}
