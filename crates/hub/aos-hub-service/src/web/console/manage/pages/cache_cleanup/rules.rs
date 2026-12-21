//! Keep rules in plain language: reading, describing, and previewing them.
//!
//! A registry's keep rule decides which of its releases a cache must hold on
//! to. The parts add up: an object stays when any part covers it.
//!
//! ```text
//! catalog      what the registry offers now
//! channels     whatever its channels point to
//! recent       the newest N releases
//! versions     every release matching a version range
//! tags         releases named one by one
//! all          every release, forever
//! ```

use std::collections::BTreeSet;

use aos_hub_api as pb;
use aos_hub_model::retention::{CanonicalSemver, RetentionSemverRequirement};
use maud::{Html, html};

use super::super::cache::shared::{FULL_PAGE, count};
use crate::service::RpcError;
use crate::web::console::manage::cx::{Cx, collect};
use crate::web::console::manage::form::{Choice, Field, Rule, Step};
use crate::web::console::manage::ui;
use crate::web::console::manage::values::Values;
use crate::web::console::manage::viz::{self, Share};

/// Grace period offered first. A week leaves time to notice a mistake.
pub(in super::super) const DEFAULT_GRACE: i64 = 7 * 86_400;

/// Most releases offered as individual checkboxes.
const TAG_CHOICES: usize = 60;

/// What a rule selects from: one registry's releases and channels.
#[derive(Debug, Default)]
pub(in super::super) struct Inventory {
    /// Releases, newest first.
    releases: Vec<pb::Release>,
    channels: Vec<pb::Channel>,
}

impl Inventory {
    /// Loads a registry's releases and channels.
    ///
    /// # Errors
    ///
    /// Returns the service failure.
    pub(in super::super) async fn load(cx: &Cx, registry: &str) -> Result<Self, RpcError> {
        let mut releases = collect(|page_token| async move {
            let request = pb::ListReleasesRequest {
                slug: registry.to_string(),
                page_size: FULL_PAGE,
                page_token,
            };
            let page = cx.svc.list_releases(cx.auth(), request).await?;
            Ok((page.releases, page.next_page_token))
        })
        .await?;
        releases.sort_by_key(|release| std::cmp::Reverse(release.tagged_at));

        let channels = collect(|page_token| async move {
            let request = pb::ListChannelsRequest {
                slug: registry.to_string(),
                page_size: FULL_PAGE,
                page_token,
            };
            let page = cx.svc.list_channels(cx.auth(), request).await?;
            Ok((page.channels, page.next_page_token))
        })
        .await?;
        Ok(Self { releases, channels })
    }

    /// Returns the releases a rule keeps by name.
    ///
    /// Packages kept only through the current catalog have no release here.
    fn kept<'a>(&'a self, selector: &pb::RetentionSelector) -> Vec<&'a pb::Release> {
        let recent = self.recent(selector);
        let targets = self.channel_targets(selector);
        let range = selector.semver.as_ref().and_then(|semver| {
            RetentionSemverRequirement::parse(&semver.requirement)
                .ok()
                .map(|requirement| (requirement, semver.include_prereleases))
        });
        let in_range = |tag: &str| {
            range.as_ref().is_some_and(|(requirement, prereleases)| {
                CanonicalSemver::parse(tag)
                    .is_ok_and(|version| requirement.matches(&version, *prereleases))
            })
        };

        self.releases
            .iter()
            .filter(|release| {
                let tag = release.semver.as_str();
                selector.all_releases
                    || recent.contains(tag)
                    || targets.contains(tag)
                    || in_range(tag)
                    || selector.release_tags.iter().any(|named| named == tag)
            })
            .collect()
    }

    fn recent(&self, selector: &pb::RetentionSelector) -> BTreeSet<&str> {
        let Some(recent) = &selector.recent_releases else {
            return BTreeSet::new();
        };
        self.releases
            .iter()
            .filter(|release| {
                CanonicalSemver::parse(&release.semver)
                    .is_ok_and(|version| recent.include_prereleases || !version.is_prerelease())
            })
            .take(recent.count as usize)
            .map(|release| release.semver.as_str())
            .collect()
    }

    fn channel_targets(&self, selector: &pb::RetentionSelector) -> BTreeSet<&str> {
        let Some(chosen) = &selector.channel_targets else {
            return BTreeSet::new();
        };
        self.channels
            .iter()
            .filter(|channel| chosen.all || chosen.names.contains(&channel.name))
            .flat_map(|channel| &channel.partitions)
            .map(|partition| partition.release.as_str())
            .collect()
    }

    /// Summarizes a rule's effect, such as "3 of 12 releases".
    pub(in super::super) fn summary(&self, selector: &pb::RetentionSelector) -> String {
        format!(
            "{} of {}",
            self.kept(selector).len(),
            count(self.releases.len() as u64, "release")
        )
    }

    /// Draws which releases a rule keeps and which it lets go.
    pub(in super::super) fn preview(&self, selector: &pb::RetentionSelector) -> Html {
        const LISTED: usize = 12;
        let kept = self.kept(selector);
        let kept_tags: BTreeSet<_> = kept.iter().map(|release| release.semver.as_str()).collect();
        let released: Vec<_> = self
            .releases
            .iter()
            .filter(|release| !kept_tags.contains(release.semver.as_str()))
            .collect();
        let (keeps, lets_go) = (kept.len() as u64, released.len() as u64);
        let list = |label: &str, releases: &[&pb::Release]| {
            html! {
                @if !releases.is_empty() {
                    p { (label) " "
                        @for (index, release) in releases.iter().take(LISTED).enumerate() {
                            @if index > 0 { ", " } (release.semver)
                        }
                        @if releases.len() > LISTED { ", and " (releases.len() - LISTED) " more" }
                        "."
                    }
                }
            }
        };

        html! {
            section.review-section {
                h2 { "Effect on today's releases" }
                @if self.releases.is_empty() {
                    p { "This registry has no releases yet. The rule applies as soon as it publishes one." }
                } @else {
                    (viz::proportion("Releases", &[
                        (Share::Keep, "Kept", keeps, count(keeps, "release")),
                        (Share::Delete, "Not kept by this rule", lets_go, count(lets_go, "release")),
                    ]))
                    (list("Keeps", &kept))
                    (list("Doesn't keep", &released))
                }
                @if selector.current_catalog {
                    p { "Packages in the current catalog also stay, whichever release they came from." }
                }
                p.dim { "Objects shared between releases stay as long as any kept release needs them, and other rules and pins still apply." }
            }
        }
    }
}

/// Describes each part of a rule as a phrase.
pub(in super::super) fn describe(selector: &pb::RetentionSelector) -> Vec<String> {
    let prereleases = |included: bool| {
        if included { ", counting previews" } else { "" }
    };
    let mut parts = Vec::new();
    if selector.all_releases {
        parts.push("Every release".to_string());
    }
    if selector.current_catalog {
        parts.push("Everything in the current catalog".to_string());
    }
    if let Some(channels) = &selector.channel_targets {
        parts.push(if channels.all {
            "Releases that any channel points to".to_string()
        } else {
            format!(
                "Releases that these channels point to: {}",
                channels.names.join(", ")
            )
        });
    }
    if let Some(recent) = &selector.recent_releases {
        let newest = match recent.count {
            1 => "The newest release".to_string(),
            amount => format!("The newest {amount} releases"),
        };
        parts.push(format!(
            "{newest}{}",
            prereleases(recent.include_prereleases)
        ));
    }
    if let Some(semver) = &selector.semver {
        parts.push(format!(
            "Versions matching {}{}",
            semver.requirement,
            prereleases(semver.include_prereleases)
        ));
    }
    if !selector.release_tags.is_empty() {
        parts.push(format!(
            "These releases: {}",
            selector.release_tags.join(", ")
        ));
    }
    parts
}

/// Describes how long objects stay after a rule stops covering them.
pub(in super::super) fn describe_grace(seconds: i64) -> String {
    if seconds <= 0 {
        "None".to_string()
    } else {
        ui::duration(seconds)
    }
}

/// Builds the steps that edit a rule, starting from `current`.
pub(super) fn steps(current: &pb::RetentionSubscriptionSpec, inventory: &Inventory) -> Vec<Step> {
    let selector = current.selector.clone().unwrap_or_default();
    let channels = selector.channel_targets.clone().unwrap_or_default();
    let scope = match &selector.channel_targets {
        None => "none",
        Some(chosen) if chosen.all => "all",
        Some(_) => "some",
    };
    let mut scopes = vec![
        Choice::new("all", "All channels")
            .about("Recommended. Machines that follow a channel can always download."),
    ];
    if !inventory.channels.is_empty() || scope == "some" {
        scopes.push(Choice::new("some", "Only some channels"));
    }
    scopes.push(Choice::new(
        "none",
        "Don't keep releases because of a channel",
    ));

    let recent = selector.recent_releases;
    let semver = selector.semver.clone();
    let grace = Field::duration("grace", "Extra time before letting go")
        .hint("How long objects stay after this rule stops covering them.")
        .help("When a new release pushes an old one out of the rule, machines may still be downloading the old one. Extra time also gives you a chance to undo a mistake. Enter 0 for none.")
        .required();
    let grace = if current.removal_grace_seconds > 0 {
        grace.base_units(current.removal_grace_seconds)
    } else {
        grace.value("0")
    };

    vec![
        Step::new("What people use now")
            .about("Keep at least these, so today's installs and updates keep working.")
            .field(
                Field::switch("catalog", "Keep the current catalog")
                    .hint("Every package the registry offers right now.")
                    .on(selector.current_catalog),
            )
            .field(
                Field::cards("channels", "Keep what channels point to", scopes)
                    .help("A channel is a named stream, such as stable, that machines follow for updates.")
                    .value(scope)
                    .required(),
            )
            .field(
                Field::checks("channel_names", "Which channels?", channel_choices(inventory, &channels.names))
                    .selected(channels.names)
                    .required()
                    .when("channels", &["some"]),
            ),
        Step::new("Older releases")
            .about("Keep more if machines roll back, or stay on older versions.")
            .field(
                Field::switch("recent", "Keep the newest releases")
                    .hint("Useful for rolling back.")
                    .on(recent.is_some()),
            )
            .field(
                Field::text("recent_count", "How many?")
                    .value(recent.as_ref().map_or(5, |recent| recent.count).to_string())
                    .rule(Rule::Range(1, 100))
                    .required()
                    .when("recent", &["on"]),
            )
            .field(
                Field::switch("recent_previews", "Count previews")
                    .hint("Includes versions such as 2.0.0-beta.1.")
                    .on(recent.as_ref().is_some_and(|recent| recent.include_prereleases))
                    .when("recent", &["on"]),
            )
            .field(
                Field::switch("versions", "Keep a range of versions")
                    .hint("Useful for a version you support for a long time.")
                    .on(semver.is_some()),
            )
            .field(
                Field::text("range", "Version range")
                    .hint("For example, >=2.4.0, <3.0.0 keeps every 2.x release from 2.4 on.")
                    .help("Compare against full versions with >=, >, <, <=, or =. Separate conditions that must all hold with commas, and alternatives with ||.")
                    .placeholder(">=2.0.0, <3.0.0")
                    .value(semver.as_ref().map(|semver| semver.requirement.clone()).unwrap_or_default())
                    .required()
                    .when("versions", &["on"]),
            )
            .field(
                Field::switch("range_previews", "Include previews in the range")
                    .on(semver.is_some_and(|semver| semver.include_prereleases))
                    .when("versions", &["on"]),
            )
            .field(
                Field::checks("tags", "Always keep these releases", tag_choices(inventory, &selector.release_tags))
                    .selected(selector.release_tags),
            )
            .field(
                Field::switch("all", "Keep every release forever")
                    .hint("Nothing published is ever cleaned up. Storage grows with each release.")
                    .on(selector.all_releases),
            ),
        Step::new("Letting go").field(grace),
    ]
}

fn channel_choices(inventory: &Inventory, selected: &[String]) -> Vec<Choice> {
    let known = inventory.channels.iter().map(|channel| {
        let choice = Choice::new(channel.name.clone(), channel.name.clone());
        if channel.frontier.is_empty() {
            choice
        } else {
            choice.about(format!("Newest release: {}", channel.frontier))
        }
    });
    let is_known = |name: &String| {
        inventory
            .channels
            .iter()
            .any(|channel| channel.name == *name)
    };
    // A removed channel stays visible, so that it can be unchecked.
    let removed = selected
        .iter()
        .filter(|name| !is_known(name))
        .map(|name| Choice::new(name.clone(), name.clone()).about("No longer exists"));
    known.chain(removed).collect()
}

fn tag_choices(inventory: &Inventory, selected: &[String]) -> Vec<Choice> {
    let mut tags: Vec<&str> = inventory
        .releases
        .iter()
        .take(TAG_CHOICES)
        .map(|release| release.semver.as_str())
        .collect();
    for tag in selected {
        if !tags.contains(&tag.as_str()) {
            tags.push(tag);
        }
    }
    tags.into_iter().map(|tag| Choice::new(tag, tag)).collect()
}

/// Reads a rule from a submitted draft.
///
/// # Errors
///
/// Returns the field to correct and what to do about it.
pub(super) fn from_values(
    values: &Values,
) -> Result<pb::RetentionSubscriptionSpec, (&'static str, String)> {
    let channel_targets = match values.get("channels") {
        "all" => Some(pb::ChannelTargetSelector {
            all: true,
            names: Vec::new(),
        }),
        "some" => Some(pb::ChannelTargetSelector {
            all: false,
            names: values.list("channel_names"),
        }),
        _ => None,
    };
    if channel_targets
        .as_ref()
        .is_some_and(|channels| !channels.all && channels.names.is_empty())
    {
        return Err(("channel_names", "Choose at least one channel.".into()));
    }

    let recent_releases = if values.flag("recent") {
        let count = values
            .integer("recent_count")
            .and_then(|count| u32::try_from(count).ok())
            .filter(|count| (1..=100).contains(count))
            .ok_or_else(|| {
                (
                    "recent_count",
                    "Enter a whole number from 1 to 100.".to_string(),
                )
            })?;
        Some(pb::RecentReleaseSelector {
            count,
            include_prereleases: values.flag("recent_previews"),
        })
    } else {
        None
    };

    let semver = if values.flag("versions") {
        let requirement = RetentionSemverRequirement::parse(values.get("range")).map_err(|_| {
            (
                "range",
                "This isn't a version range. Use full versions, like >=2.0.0, <3.0.0.".to_string(),
            )
        })?;
        Some(pb::SemverRetentionSelector {
            requirement: requirement.canonical().to_string(),
            include_prereleases: values.flag("range_previews"),
        })
    } else {
        None
    };

    let selector = pb::RetentionSelector {
        current_catalog: values.flag("catalog"),
        channel_targets,
        recent_releases,
        release_tags: values.list("tags"),
        semver,
        all_releases: values.flag("all"),
    };
    if describe(&selector).is_empty() {
        return Err((
            "catalog",
            "Keep at least one thing. To stop keeping anything for this registry, remove the rule instead."
                .into(),
        ));
    }

    let removal_grace_seconds = values.quantity("grace").ok_or_else(|| {
        (
            "grace",
            "Enter how long, or 0 for no extra time.".to_string(),
        )
    })?;
    Ok(pb::RetentionSubscriptionSpec {
        selector: Some(selector),
        removal_grace_seconds,
    })
}

/// Returns the rule suggested for a newly connected registry.
pub(in super::super) fn recommended() -> pb::RetentionSubscriptionSpec {
    pb::RetentionSubscriptionSpec {
        selector: Some(pb::RetentionSelector {
            current_catalog: true,
            channel_targets: Some(pb::ChannelTargetSelector {
                all: true,
                names: Vec::new(),
            }),
            ..Default::default()
        }),
        removal_grace_seconds: DEFAULT_GRACE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inventory() -> Inventory {
        let release = |semver: &str, tagged_at: i64| pb::Release {
            semver: semver.into(),
            tagged_at,
            ..Default::default()
        };
        Inventory {
            releases: vec![
                release("2.1.0-rc.1", 5),
                release("2.0.0", 4),
                release("1.1.0", 3),
                release("1.0.0", 2),
            ],
            channels: vec![pb::Channel {
                name: "stable".into(),
                frontier: "2.0.0".into(),
                partitions: vec![pb::Partition {
                    release: "1.1.0".into(),
                    ..Default::default()
                }],
            }],
        }
    }

    fn kept(body: &str) -> Vec<String> {
        let values = Values::from_body(body.as_bytes());
        let spec = from_values(&values).unwrap();
        inventory()
            .kept(&spec.selector.unwrap())
            .into_iter()
            .map(|release| release.semver.clone())
            .collect()
    }

    #[test]
    fn parts_of_a_rule_add_up() {
        assert_eq!(kept("channels=all&grace=0"), ["1.1.0"]);
        assert_eq!(kept("recent=on&recent_count=1&grace=0"), ["2.0.0"]);
        assert_eq!(
            kept("recent=on&recent_count=1&recent_previews=on&grace=0"),
            ["2.1.0-rc.1"]
        );
        assert_eq!(
            kept("versions=on&range=%3E%3D1.0.0%2C%3C2.0.0&grace=0"),
            ["1.1.0", "1.0.0"]
        );
        assert_eq!(kept("channels=all&tags=1.0.0&grace=0"), ["1.1.0", "1.0.0"]);
        assert_eq!(kept("all=on&grace=0").len(), 4);
    }

    #[test]
    fn drafts_that_keep_nothing_or_make_no_sense_are_corrected() {
        let field = |body: &str| {
            from_values(&Values::from_body(body.as_bytes()))
                .unwrap_err()
                .0
        };
        assert_eq!(field("channels=none&grace=0"), "catalog");
        assert_eq!(field("channels=some&grace=0"), "channel_names");
        assert_eq!(field("versions=on&range=banana&grace=0"), "range");
        assert_eq!(field("recent=on&recent_count=0&grace=0"), "recent_count");
        assert_eq!(field("catalog=on"), "grace");
    }

    #[test]
    fn the_recommended_rule_survives_editing_unchanged() {
        let values = Values::from_body(b"catalog=on&channels=all&grace=7&grace__unit=86400");
        assert_eq!(from_values(&values).unwrap(), recommended());
    }

    #[test]
    fn descriptions_name_every_part() {
        let values = Values::from_body(
            b"catalog=on&channels=some&channel_names=stable&recent=on&recent_count=3&versions=on&range=%3E%3D1.0.0%2C%3C2.0.0&tags=1.0.0&all=on&grace=0",
        );
        let selector = from_values(&values).unwrap().selector.unwrap();
        assert_eq!(describe(&selector).len(), 6);
    }
}
