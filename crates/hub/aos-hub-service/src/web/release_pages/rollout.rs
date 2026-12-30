//! How a channel divides its 256 buckets among releases.

use std::collections::BTreeMap;

use aos_hub_db::db::ChannelSummary;
use maud::{Html, html};

use crate::web::console_render::urlencode;
use crate::web::release_browse::{normalize_release_semver, release_href, release_order};

/// Number of distinct swatch colors available to a channel's releases.
pub(crate) const ROLLOUT_PALETTE: usize = 6;

/// Formats a percentage of the protocol's 256 rollout buckets.
pub(crate) fn percentage(count: usize) -> String {
    let scaled = count as u128 * 100;
    if scaled.is_multiple_of(256) {
        format!("{}", scaled / 256)
    } else {
        let tenths = (count as u128 * 1000 + 128) / 256;
        format!("{}.{}", tenths / 10, tenths % 10)
    }
}

/// Lists a channel's assigned releases with their bucket counts, newest first,
/// followed by the unassigned remainder.
///
/// Every channel rendering derives its colour from a release's position in
/// this list, so the rollout bar, its labels, and the bucket map agree.
pub(crate) fn rollout_shares(channel: &ChannelSummary) -> Vec<(Option<&str>, usize)> {
    let mut counts = BTreeMap::<Option<&str>, usize>::new();
    for bucket in 0..256 {
        *counts
            .entry(
                channel
                    .partitions
                    .get(bucket)
                    .and_then(|value| value.as_deref())
                    .map(normalize_release_semver),
            )
            .or_default() += 1;
    }
    let mut releases = counts.into_iter().collect::<Vec<_>>();
    releases.sort_by(|(a, _), (b, _)| match (a, b) {
        (Some(a), Some(b)) => release_order(a, b),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => std::cmp::Ordering::Equal,
    });
    releases
}

/// Renders the complete channel distribution, including unassigned buckets.
///
/// The list beside the bar states every share, so the bar is decorative for
/// screen readers.
pub(crate) fn rollout_distribution(slug: &str, channel: &ChannelSummary) -> Html {
    let shares = rollout_shares(channel);
    let mut offset = 0;
    let segments: Vec<_> = shares
        .into_iter()
        .enumerate()
        .map(|(index, (release, count))| {
            let start = offset;
            offset += count;
            (
                format!("r{}", index % ROLLOUT_PALETTE),
                release,
                start,
                count,
            )
        })
        .collect();

    html! {
        div.rollout-distribution {
            svg.rollout-bar viewBox="0 0 256 8" preserveAspectRatio="none" aria-hidden="true" {
                @for (color, release, start, count) in &segments {
                    rect.rollout-segment.(color).unassigned[release.is_none()]
                        x=(start) y="0" width=(count) height="8" {}
                }
            }
            ul.rollout-labels {
                @for (color, release, _, count) in &segments {
                    li {
                        span.rollout-swatch.(color).unassigned[release.is_none()] aria-hidden="true" {}
                        @match release {
                            Some(release) => a href=(release_href(slug, release)) { (release) },
                            None => "Unassigned",
                        }
                        ": " strong { (percentage(*count)) "%" }
                        " " span.dim { "(" (count) "/256 buckets)" }
                    }
                }
            }
        }
    }
}

/// Renders the channels that currently give `version` to any machine.
pub(crate) fn channel_participation(
    slug: &str,
    version: &str,
    channels: &[ChannelSummary],
) -> Html {
    let normalized = normalize_release_semver(version);
    let assigned = |channel: &ChannelSummary| {
        channel
            .partitions
            .iter()
            .filter(|release| release.as_deref().map(normalize_release_semver) == Some(normalized))
            .count()
    };
    let participating: Vec<_> = channels
        .iter()
        .map(|channel| {
            let is_target =
                channel.frontier.as_deref().map(normalize_release_semver) == Some(normalized);
            (channel, assigned(channel), is_target)
        })
        .filter(|(_, count, is_target)| *count > 0 || *is_target)
        .collect();

    html! {
        @if participating.is_empty() { span.dim { "No current channel assignments" } }
        @for (channel, count, is_target) in participating {
            div {
                a href=(format!("/{slug}/-/channels/{}", urlencode(&channel.name))) { (channel.name) }
                " · " (percentage(count)) "% of rollout buckets"
                @if is_target { " · target" }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channel_participation_and_rollout_shares_normalize_release_prefixes() {
        let channels = vec![ChannelSummary {
            name: "edge".into(),
            frontier: Some("release-2026.12.0-dev.1".into()),
            partitions: vec![Some("release-2026.12.0-dev.1".into()); 256],
        }];

        let shares = rollout_shares(&channels[0]);
        assert_eq!(shares, vec![(Some("2026.12.0-dev.1"), 256)]);

        let participation =
            channel_participation("demo/main", "2026.12.0-dev.1", &channels).into_string();
        assert!(participation.contains("/demo/main/-/channels/edge"));
        assert!(participation.contains("100% of rollout buckets"));
        assert!(participation.contains("target"));
    }
}
