//! Release maturity, release trains, and which of them are supported.
//!
//! A train is every release sharing a `major.minor` version, such as 2026.9.

use aos_hub_db::db::{ChannelSummary, ReleaseRow};
use aos_registry_format::support::{Date, SupportKind, SupportPolicy, SupportState};
use maud::{Html, html};

use crate::web::release_browse::{normalize_release_semver, release_href};

/// Maturity of one release version, read from its semantic-version suffix.
///
/// The registry's calendar trains use `-rc.N` for candidates and `-dev.…` for
/// edge snapshots; any other prerelease suffix is reported as a plain
/// prerelease so unfamiliar tags are never mislabelled as stable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReleaseStatus {
    /// A final release with no prerelease suffix.
    Stable,
    /// A release candidate (`-rc.N`).
    Candidate,
    /// An edge snapshot (`-dev.…`).
    Edge,
    /// Any other prerelease suffix.
    Prerelease,
}

impl ReleaseStatus {
    /// Classifies a version string.
    pub(crate) fn of(version: &str) -> Self {
        match semver::Version::parse(version) {
            Ok(parsed) if parsed.pre.is_empty() => Self::Stable,
            Ok(parsed) => {
                let first = parsed.pre.as_str().split('.').next().unwrap_or_default();
                match first {
                    "rc" => Self::Candidate,
                    "dev" => Self::Edge,
                    _ => Self::Prerelease,
                }
            }
            Err(_) => Self::Prerelease,
        }
    }

    /// The query value and label pair used by the filter form.
    pub(crate) const ALL: [(Self, &'static str, &'static str); 4] = [
        (Self::Stable, "stable", "Stable"),
        (Self::Candidate, "candidate", "Candidate"),
        (Self::Edge, "edge", "Edge"),
        (Self::Prerelease, "prerelease", "Other prerelease"),
    ];

    /// Query value for the policy-dependent long-term-support filter, which
    /// selects stable releases whose train the registry marks as LTS.
    pub(crate) const LTS_TOKEN: &'static str = "lts";

    pub(super) fn label(self) -> &'static str {
        Self::ALL
            .iter()
            .find(|(status, _, _)| *status == self)
            .map(|(_, _, label)| *label)
            .unwrap_or("Prerelease")
    }

    pub(super) fn parse(token: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .find(|(_, candidate, _)| *candidate == token)
            .map(|(status, _, _)| *status)
    }
}

/// The `major.minor` train a version belongs to, when it parses.
pub(super) fn train_of(version: &str) -> Option<(u64, u64)> {
    semver::Version::parse(version)
        .ok()
        .map(|parsed| (parsed.major, parsed.minor))
}

/// One stable train and the newest release inside it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TrainSummary {
    /// First two version fields.
    pub train: (u64, u64),
    /// Newest stable version in the train.
    pub latest: String,
    /// Support class under the registry's policy.
    pub kind: SupportKind,
    /// Where the train stands today.
    pub state: SupportState,
    /// Channels whose frontier currently names a release in this train.
    pub channels: Vec<String>,
}

impl TrainSummary {
    /// Whether the train still receives updates.
    pub(crate) fn supported(&self) -> bool {
        self.state.is_supported()
    }
}

/// Groups releases into trains, newest first, keeping each train's newest
/// release (a candidate counts for its train), and classifies each one.
///
/// The registry's committed policy decides; without one, the default policy
/// applies (the newest two trains are supported, matching the retention floor
/// in the release model). A train a channel currently targets stays supported
/// regardless, because hosts are still being moved onto it.
pub(crate) fn release_trains(
    releases: &[ReleaseRow],
    channels: &[ChannelSummary],
    policy: Option<&SupportPolicy>,
    today: Date,
) -> Vec<TrainSummary> {
    let fallback = SupportPolicy::default();
    let policy = policy.unwrap_or(&fallback);
    let mut trains: Vec<TrainSummary> = Vec::new();
    for release in releases {
        let Some(train) = train_of(&release.semver) else {
            continue;
        };
        if trains.iter().any(|summary| summary.train == train) {
            continue;
        }
        trains.push(TrainSummary {
            train,
            latest: release.semver.clone(),
            kind: policy.kind(train),
            state: SupportState::EndOfLife { until: None },
            channels: Vec::new(),
        });
    }
    for (index, summary) in trains.iter_mut().enumerate() {
        summary.channels = channels
            .iter()
            .filter(|channel| {
                channel
                    .frontier
                    .as_deref()
                    .map(normalize_release_semver)
                    .and_then(train_of)
                    .is_some_and(|train| train == summary.train)
            })
            .map(|channel| channel.name.clone())
            .collect();
        summary.state = match policy.classify(summary.train, index, today) {
            SupportState::EndOfLife { until } if !summary.channels.is_empty() => {
                SupportState::Supported { until }
            }
            state => state,
        };
    }
    trains
}

/// Renders the support board: one tile per supported train, newest train
/// first, showing that train's newest release and the channels targeting it.
/// Trains that no longer receive updates are not listed.
pub(super) fn support_board(
    slug: &str,
    releases: &[ReleaseRow],
    channels: &[ChannelSummary],
    policy: Option<&SupportPolicy>,
    today: Date,
) -> Html {
    let trains = release_trains(releases, channels, policy, today);
    html! {
        section.support-board aria-label="Supported releases" {
            @for train in trains.iter().filter(|train| train.supported()) {
                (support_tile(slug, train))
            }
        }
    }
}

fn support_tile(slug: &str, summary: &TrainSummary) -> Html {
    let (major, minor) = summary.train;
    // Only a stated end date earns a line; an open-ended train says nothing
    // and the release page carries the full policy.
    let (class, until) = match &summary.state {
        SupportState::EndingSoon { until } => ("supported ending", Some(until)),
        SupportState::Supported { until } => ("supported", until.as_ref()),
        SupportState::EndOfLife { .. } => ("supported", None),
    };
    html! {
        a.support-tile.(class) href=(release_href(slug, &summary.latest)) {
            span.support-train {
                (major) "." (minor)
                @if summary.kind == SupportKind::Lts { " · LTS" }
            }
            strong { (summary.latest) }
            @if let Some(until) = until { span.support-state { "Until " (until.to_string()) } }
            @if !summary.channels.is_empty() { span.support-channels { (summary.channels.join(" · ")) } }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::web::browse::BrowseQuery;
    use crate::web::release_pages::directory::{filter_form, filter_query, filter_releases};

    fn release(version: &str) -> ReleaseRow {
        ReleaseRow {
            semver: version.into(),
            tag_oid: format!("tag-{version}"),
            commit_oid: format!("commit-{version}"),
            signer: Some("signer".into()),
            tagged_at: Some(1),
            pack_present: true,
        }
    }
    fn channel(name: &str, frontier: &str) -> ChannelSummary {
        ChannelSummary {
            name: name.into(),
            frontier: Some(frontier.into()),
            partitions: vec![Some(frontier.to_string()); 256],
        }
    }
    #[test]
    fn status_reads_the_calendar_train_suffixes() {
        assert_eq!(ReleaseStatus::of("2026.9.1"), ReleaseStatus::Stable);
        assert_eq!(
            ReleaseStatus::of("2026.10.0-rc.2"),
            ReleaseStatus::Candidate
        );
        assert_eq!(
            ReleaseStatus::of("2026.10.0-dev.20260902.1"),
            ReleaseStatus::Edge
        );
        assert_eq!(
            ReleaseStatus::of("2026.10.0-beta.1"),
            ReleaseStatus::Prerelease
        );
        assert_eq!(
            ReleaseStatus::of("not-a-version"),
            ReleaseStatus::Prerelease
        );
        assert_eq!(ReleaseStatus::parse("edge"), Some(ReleaseStatus::Edge));
        assert_eq!(ReleaseStatus::parse("nope"), None);
    }
    #[test]
    fn trains_group_stable_releases_and_mark_support() {
        let releases = ["2026.9.2", "2026.9.1", "2026.8.3", "2026.7.0", "2025.12.4"]
            .iter()
            .map(|version| release(version))
            .collect::<Vec<_>>();
        let channels = vec![channel("stable", "2026.9.2"), channel("lts", "2025.12.4")];
        let today = Date::parse("2026-09-05").unwrap();
        let trains = release_trains(&releases, &channels, None, today);
        assert_eq!(
            trains
                .iter()
                .map(|train| train.latest.as_str())
                .collect::<Vec<_>>(),
            vec!["2026.9.2", "2026.8.3", "2026.7.0", "2025.12.4"]
        );
        assert!(trains[0].supported() && trains[0].channels == vec!["stable"]);
        assert!(trains[1].supported() && trains[1].channels.is_empty());
        assert!(
            !trains[2].supported(),
            "third train is end of life by default"
        );
        assert!(
            trains[3].supported(),
            "a channel target keeps an old train supported"
        );
        assert!(
            trains
                .iter()
                .all(|train| train.kind == SupportKind::Standard)
        );
    }
    #[test]
    fn policy_dates_and_kinds_override_the_rolling_default() {
        let releases = ["2026.9.2", "2026.8.3", "2026.7.0", "2025.12.4"]
            .iter()
            .map(|version| release(version))
            .collect::<Vec<_>>();
        let policy: SupportPolicy = serde_json::from_str(
            r#"{"default":{"kind":"standard","superseded_after_trains":1},
                "trains":{"2025.12":{"kind":"lts","supported_until":"2027-12-31"},
                          "2026.8":{"supported_until":"2026-09-30"}}}"#,
        )
        .unwrap();
        let today = Date::parse("2026-09-05").unwrap();
        let trains = release_trains(&releases, &[], Some(&policy), today);
        assert_eq!(
            trains[0].state,
            SupportState::Supported { until: None },
            "newest train is implicit and supported"
        );
        assert_eq!(
            trains[1].state,
            SupportState::EndingSoon {
                until: Date::parse("2026-09-30").unwrap()
            }
        );
        assert_eq!(trains[2].state, SupportState::EndOfLife { until: None });
        assert_eq!(trains[3].kind, SupportKind::Lts);
        assert!(trains[3].supported());

        let board = support_board("org/main", &releases, &[], Some(&policy), today).into_string();
        assert!(board.contains("<span class=\"support-train\">2025.12 · LTS</span>"));
        assert!(board.contains("class=\"support-tile supported ending\""));
        assert!(board.contains("<span class=\"support-state\">Until 2026-09-30</span>"));
        assert!(!board.contains(">Supported<"));
        assert!(
            !board.contains("2026.7"),
            "end-of-life trains are not listed"
        );

        let query = BrowseQuery {
            status: Some("lts".into()),
            ..BrowseQuery::default()
        };
        let matched = filter_releases(&releases, &query, Some(&policy))
            .into_iter()
            .map(|release| release.semver.as_str())
            .collect::<Vec<_>>();
        assert_eq!(matched, vec!["2025.12.4"]);
        assert!(filter_releases(&releases, &query, None).is_empty());
        let form = filter_form("org/main", &releases, &query, Some(&policy)).into_string();
        assert!(form.contains("<option value=\"lts\" selected>Long-term support</option>"));
        let plain = filter_form("org/main", &releases, &BrowseQuery::default(), None).into_string();
        assert!(!plain.contains("value=\"lts\""));
    }
    #[test]
    fn filters_select_by_train_and_status() {
        let releases = ["2026.9.2", "2026.9.0-rc.1", "2026.8.3", "2025.12.4"]
            .iter()
            .map(|version| release(version))
            .collect::<Vec<_>>();
        let query = BrowseQuery {
            major: Some("2026".into()),
            status: Some("stable".into()),
            ..BrowseQuery::default()
        };
        let matched = filter_releases(&releases, &query, None)
            .into_iter()
            .map(|release| release.semver.as_str())
            .collect::<Vec<_>>();
        assert_eq!(matched, vec!["2026.9.2", "2026.8.3"]);
        let query = BrowseQuery {
            minor: Some("9".into()),
            ..BrowseQuery::default()
        };
        assert_eq!(filter_releases(&releases, &query, None).len(), 2);
        assert_eq!(filter_query(&query), "minor=9");
        let today = Date::parse("2026-09-05").unwrap();
        let board = support_board(
            "org/main",
            &releases,
            &[channel("stable", "2026.9.2")],
            None,
            today,
        )
        .into_string();
        assert!(
            board.contains("<span class=\"support-train\">2026.9</span><strong>2026.9.2</strong>")
        );
        assert!(board.contains("<span class=\"support-channels\">stable</span>"));
        assert!(
            !board.contains("2026.9.0-rc.1"),
            "candidates join their train"
        );
        assert!(
            !board.contains("2025.12"),
            "end-of-life trains are not listed"
        );
        assert!(board.find("2026.9").unwrap() < board.find("2026.8").unwrap());
    }

    #[test]
    fn release_trains_normalize_prefixed_channel_frontiers() {
        let releases = vec![release("2026.12.0-dev.1")];
        let channels = vec![channel("edge", "release-2026.12.0-dev.1")];
        let today = Date::parse("2026-12-30").unwrap();

        let trains = release_trains(&releases, &channels, None, today);
        assert_eq!(trains.len(), 1);
        assert_eq!(trains[0].train, (2026, 12));
        assert_eq!(trains[0].channels, vec!["edge"]);
        assert!(trains[0].supported());
    }
}
