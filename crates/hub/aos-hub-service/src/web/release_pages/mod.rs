//! Release pages and live channel rollout summaries.
//!
//! Release contents and notes come from immutable publications. Channel
//! participation is current state: its percentages count the protocol's 256
//! rollout buckets, never machines observed running a release.
//!
//! - `trains`: release maturity, trains, and the support board.
//! - `directory`: the filterable list of releases.
//! - `detail`: one release, its notes, and its qualification record.
//! - `compare`: what changed between two releases.
//! - `rollout`: how a channel divides its buckets among releases.

mod compare;
mod detail;
mod directory;
mod rollout;
mod trains;

use std::collections::BTreeMap;

use aos_hub_db::db::Database;

pub(crate) use compare::{ContractSurfaceChip, PackageChanges, compare_page};
pub(crate) use detail::release_page;
pub(crate) use directory::releases_page;
pub(crate) use rollout::{
    ROLLOUT_PALETTE, channel_participation, percentage, rollout_distribution, rollout_shares,
};

/// Published content counts, distinguishing incomplete projections from empty sets.
#[derive(Debug, Clone, Default)]
pub struct ReleaseContents {
    /// Number of packages, absent while the catalog is still indexing.
    pub packages: Option<usize>,
    /// Number of exact documentation objects, absent while still indexing.
    pub documentation: Option<usize>,
    /// Number of signed system images.
    pub images: usize,
    /// Number of signed container roots.
    pub containers: usize,
}

/// Loads counts without reading full historical package catalogs.
pub(crate) async fn content_counts(
    db: &Database,
    registry_id: i64,
) -> anyhow::Result<BTreeMap<String, ReleaseContents>> {
    let (catalogs, images, containers) = futures_util::future::join3(
        db.release_browse_counts(registry_id),
        db.list_system_images(registry_id),
        db.list_release_browse_containers(registry_id),
    )
    .await;
    let mut result = BTreeMap::<String, ReleaseContents>::new();
    for (release, packages, documentation) in catalogs? {
        let counts = result.entry(release).or_default();
        counts.packages = Some(packages);
        counts.documentation = Some(documentation);
    }
    for image in images? {
        result.entry(image.release).or_default().images += 1;
    }
    for container in containers? {
        result.entry(container.release).or_default().containers += 1;
    }
    Ok(result)
}

/// Pairs each kind of content with its page, name, and count.
///
/// A count is absent while that part of the release is still being indexed.
fn content_sections(
    contents: &ReleaseContents,
) -> [(&'static str, &'static str, Option<usize>); 4] {
    [
        ("packages", "Packages", contents.packages),
        ("docs", "Docs", contents.documentation),
        ("images", "Images", Some(contents.images)),
        ("containers", "Containers", Some(contents.containers)),
    ]
}

/// Builds the address that shows what changed between two releases.
fn compare_href(slug: &str, from: &str, to: &str) -> String {
    let query = super::browse_pages::query_string(&[("from", Some(from)), ("to", Some(to))]);
    format!("/{slug}/-/releases?{query}")
}
