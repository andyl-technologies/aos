//! System image downloads: pick a disk, fetch it, and check it.

use std::collections::{BTreeMap, BTreeSet};

use aos_hub_db::db::{ChannelSummary, IndexStatus, IndexedSystemImage, RegistryRecord};
use aos_hub_model::clock::Instant;
use aos_registry_format::manifest::{ImageCompression, ImageTarget};
use maud::{Html, html};

use super::chrome::{
    catalog_select, clear_link, command, crumb, document, hash, hidden_inputs, pager_nav,
    query_string, registry_crumbs, state_line,
};
use super::setup::shell_argument;
use super::{IMAGES_PER_PAGE, RegistrySetup};
use crate::web::console::manage::ui;
use crate::web::console_render::{Pager, SessionIndicator, urlencode};
use crate::web::release_browse::{
    ReleaseContext, normalize_release_semver, release_href, release_order,
};
use crate::web::render::human_size;

/// Every place an image can run, with its query token and display name.
const TARGETS: [(ImageTarget, &str, &str); 5] = [
    (ImageTarget::BareMetal, "bare-metal", "Bare metal"),
    (ImageTarget::QemuKvm, "qemu-kvm", "QEMU/KVM"),
    (ImageTarget::Openstack, "openstack", "OpenStack"),
    (ImageTarget::Vmware, "vmware", "VMware"),
    (ImageTarget::HyperV, "hyper-v", "Hyper-V"),
];

/// Simultaneous structured and free-text image-catalog filters.
#[derive(Debug, Clone, Copy, Default)]
pub struct ImageBrowse<'a> {
    /// Requested 1-based result page.
    pub page_number: usize,
    /// Search fallback across package, release, channel, architecture, format, and target.
    pub query: Option<&'a str>,
    /// Exact release identity.
    pub release: Option<&'a str>,
    /// Exact channel identity.
    pub channel: Option<&'a str>,
    /// Exact architecture identity.
    pub architecture: Option<&'a str>,
    /// Exact disk format.
    pub format: Option<&'a str>,
    /// Exact end-user target token.
    pub target: Option<&'a str>,
}

impl<'a> ImageBrowse<'a> {
    /// Drops blank values, which an unfiltered menu submits.
    fn normalized(self) -> Self {
        let present =
            |value: Option<&'a str>| value.map(str::trim).filter(|value| !value.is_empty());
        Self {
            page_number: self.page_number,
            query: present(self.query),
            release: present(self.release),
            channel: present(self.channel),
            architecture: present(self.architecture),
            format: present(self.format),
            target: present(self.target),
        }
    }

    /// Whether `image`, offered by `channels`, passes every filter.
    ///
    /// `needle` is the lowercase free-text query.
    fn admits(
        &self,
        image: &IndexedSystemImage,
        channels: &BTreeSet<&str>,
        needle: Option<&str>,
    ) -> bool {
        let targets = targets(image);
        let is = |filter: Option<&str>, value: &str| filter.is_none_or(|filter| filter == value);
        let matches_release = self.release.is_none_or(|filter| {
            filter == image.release
                || normalize_release_semver(filter) == normalize_release_semver(&image.release)
        });
        let matches_fields = matches_release
            && is(self.architecture, &image.delivery.architecture)
            && is(self.format, &image.format)
            && self
                .channel
                .is_none_or(|channel| channels.contains(channel))
            && self
                .target
                .is_none_or(|target| targets.iter().any(|(token, _)| *token == target));
        if !matches_fields {
            return false;
        }

        let Some(needle) = needle else { return true };
        [
            image.package.as_str(),
            &image.release,
            &image.delivery.architecture,
            &image.format,
            &image.delivery.sha256,
            &image.delivery.filename,
        ]
        .into_iter()
        .chain(channels.iter().copied())
        .chain(targets.iter().flat_map(|(token, label)| [*token, *label]))
        .any(|text| text.to_lowercase().contains(needle))
    }
}

/// Everything about the request that an image row needs to build its links.
struct Origin<'a> {
    registry: &'a RegistryRecord,
    setup: &'a RegistrySetup,
    download_base: Option<&'a str>,
    hub_url: &'a str,
}

/// Renders the image catalog for one release, or for all of them.
#[allow(clippy::too_many_arguments)]
pub fn images_page(
    registry: &RegistryRecord,
    status: Option<&IndexStatus>,
    images: &[IndexedSystemImage],
    channels: &[ChannelSummary],
    download_base: Option<&str>,
    hub_url: &str,
    browse: &ImageBrowse<'_>,
    context: &ReleaseContext,
    started: Instant,
    session: &SessionIndicator,
) -> String {
    let slug = &registry.slug;
    let path = format!("/{slug}/-/images");
    let mut browse = browse.normalized();
    browse.release = context.selected().or(browse.release);
    // Channel filtering applies only across `release=all`. When a specific
    // release is selected, the channel dropdown is hidden, so clear any stale
    // `channel=` filter instead of trapping the user in an invisible filter.
    if !context.is_all() {
        browse.channel = None;
    }

    let setup = RegistrySetup::new(registry, status, download_base, &[]);
    let origin = Origin {
        registry,
        setup: &setup,
        download_base,
        hub_url,
    };
    let release_channels = release_channels(channels);
    let no_channels = BTreeSet::new();
    let channels_of = |image: &IndexedSystemImage| {
        release_channels
            .get(normalize_release_semver(&image.release))
            .unwrap_or(&no_channels)
    };

    // Without a selected release only an explicit "all" lists anything.
    let is_listing = browse.release.is_some() || context.is_all();
    let needle = browse.query.map(str::to_lowercase);
    let mut matches: Vec<_> = images
        .iter()
        .filter(|image| is_listing && browse.admits(image, channels_of(image), needle.as_deref()))
        .collect();
    matches.sort_by(|left, right| {
        release_order(&left.release, &right.release)
            .then_with(|| left.package.cmp(&right.package))
            .then_with(|| left.delivery.architecture.cmp(&right.delivery.architecture))
            .then_with(|| left.format.cmp(&right.format))
    });

    let pager = Pager::new(browse.page_number, IMAGES_PER_PAGE, matches.len());
    let page = pager.slice(&matches);
    let kept: Vec<(&str, &str)> = [
        ("q", browse.query),
        ("architecture", browse.architecture),
        ("format", browse.format),
        ("target", browse.target),
    ]
    .into_iter()
    .filter_map(|(name, value)| Some((name, value?)))
    .collect();
    let page_query = query_string(&[
        ("q", browse.query),
        ("release", context.query_value()),
        ("channel", browse.channel),
        ("architecture", browse.architecture),
        ("format", browse.format),
        ("target", browse.target),
    ]);

    let show_channel = context.is_all();
    let image_noun = if matches.len() == 1 {
        "image"
    } else {
        "images"
    };

    let body = html! {
        (context.bar(slug, "images", &path, &kept))
        h1 { "Images" }
        (target_picker(&path, context.query_value(), &browse))
        (filter_form(&path, images, channels, &browse, context.query_value(), show_channel))
        @if matches.is_empty() {
            (ui::empty(
                "No matching images",
                Some(clear_link(&path, context.query_value())),
            ))
        } @else {
            p.dim { (matches.len()) " " (image_noun) " · page " (pager.page()) " of " (pager.pages()) }
            div.table-scroll role="region" aria-label="System images" tabindex="0" {
                table.images-table {
                    thead { tr {
                        th scope="col" { "Release" }
                        @if show_channel { th scope="col" { "Channel" } }
                        th scope="col" { "Architecture" }
                        th scope="col" { "Format" }
                        th scope="col" { "Size" }
                        th scope="col" { "Download" }
                    } }
                    @for (index, image) in page.iter().enumerate() {
                        @let starts_release = index == 0 || page[index - 1].release != image.release;
                        @if context.is_all() && starts_release {
                            tbody.release-group { tr { th colspan=(if show_channel { 6 } else { 5 }) {
                                a href=(release_href(slug, &image.release)) { "Release " (image.release) }
                            } } }
                        }
                        (image_rows(image, channels_of(image), show_channel, &origin))
                    }
                }
            }
            (pager_nav(pager, &path, &page_query))
        }
    };

    document(
        &format!("{slug} images"),
        &registry_crumbs(slug, &[crumb("Images")]),
        body,
        &state_line(status, started),
        session,
    )
}

/// Maps each release to the channels that currently give it to any machine.
fn release_channels(channels: &[ChannelSummary]) -> BTreeMap<&str, BTreeSet<&str>> {
    let mut by_release = BTreeMap::<&str, BTreeSet<&str>>::new();
    for channel in channels {
        for release in channel
            .frontier
            .iter()
            .chain(channel.partitions.iter().flatten())
        {
            by_release
                .entry(normalize_release_semver(release))
                .or_default()
                .insert(&channel.name);
        }
    }
    by_release
}

/// Returns the `(token, label)` of each place `image` can run.
fn targets(image: &IndexedSystemImage) -> Vec<(&'static str, &'static str)> {
    TARGETS
        .into_iter()
        .filter(|(target, _, _)| image.delivery.compatible_targets.contains(target))
        .map(|(_, token, label)| (token, label))
        .collect()
}

/// Renders one link per place to run AOS, keeping the other filters.
fn target_picker(path: &str, release: Option<&str>, browse: &ImageBrowse<'_>) -> Html {
    let href = |target: Option<&str>| {
        let query = query_string(&[
            ("q", browse.query),
            ("release", release),
            ("channel", browse.channel),
            ("architecture", browse.architecture),
            ("format", browse.format),
            ("target", target),
        ]);
        if query.is_empty() {
            path.to_string()
        } else {
            format!("{path}?{query}")
        }
    };
    html! {
        nav.target-picker aria-label="Target" {
            span { "Target" }
            a href=(href(None)) aria-current=[browse.target.is_none().then_some("true")] { "All" }
            @for (_, token, label) in TARGETS {
                a href=(href(Some(token))) aria-current=[(browse.target == Some(token)).then_some("true")] { (label) }
            }
        }
    }
}

fn filter_form(
    path: &str,
    images: &[IndexedSystemImage],
    channels: &[ChannelSummary],
    browse: &ImageBrowse<'_>,
    release: Option<&str>,
    show_channel: bool,
) -> Html {
    let options = |values: BTreeSet<&str>| {
        values
            .into_iter()
            .map(|value| (value.to_string(), value.to_string()))
            .collect::<Vec<_>>()
    };
    let architectures = options(
        images
            .iter()
            .map(|image| image.delivery.architecture.as_str())
            .collect(),
    );
    let formats = options(images.iter().map(|image| image.format.as_str()).collect());
    let channels: Vec<_> = channels
        .iter()
        .map(|channel| (channel.name.clone(), channel.name.clone()))
        .collect();
    let mut kept: Vec<(&str, &str)> = Vec::new();
    if let Some(release) = release.filter(|release| !release.is_empty()) {
        kept.push(("release", release));
    }
    if let Some(target) = browse.target {
        kept.push(("target", target));
    }

    html! {
        form.catalog-filters method="get" action=(path) role="search" aria-label="Search images" {
            (hidden_inputs(&kept))
            div.catalog-search {
                label {
                    "Search"
                    input type="search" name="q" value=(browse.query.unwrap_or(""))
                        placeholder="Package, checksum, or filename";
                }
                button type="submit" { "Search" }
                (clear_link(path, release))
            }
            div.catalog-filter-fields {
                @if show_channel {
                    (catalog_select("channel", "Channel", "All channels", &channels, browse.channel))
                }
                (catalog_select("architecture", "Architecture", "All architectures", &architectures, browse.architecture))
                (catalog_select("format", "Format", "All formats", &formats, browse.format))
            }
        }
    }
}

fn image_rows(
    image: &IndexedSystemImage,
    channels: &BTreeSet<&str>,
    show_channel: bool,
    origin: &Origin<'_>,
) -> Html {
    let slug = &origin.registry.slug;
    let delivery = &image.delivery;
    let target_labels: Vec<_> = targets(image).into_iter().map(|(_, label)| label).collect();
    let detail_colspan = if show_channel { 5 } else { 4 };

    html! {
        tbody.image-artifact {
            tr.image-summary {
                td {
                    a href=(release_href(slug, &image.release)) { (image.release) }
                    div.subline { (image.package) }
                }
                @if show_channel {
                    td {
                        @if channels.is_empty() { "—" }
                        @for (index, channel) in channels.iter().enumerate() {
                            @if index > 0 { ", " }
                            a href=(format!("/{slug}/-/channels/{}", urlencode(channel))) { (channel) }
                        }
                    }
                }
                td { (delivery.architecture) }
                td { (image.format) div.subline { (format_hint(&image.format)) } }
                td { (human_size(delivery.byte_size)) }
                td { (download(image, origin)) }
            }
            tr.image-detail {
                th scope="row" { "Details" }
                td colspan=(detail_colspan) {
                    details {
                        summary { "Verify & details" }
                        p.dim {
                            code { "aos image download" } " verifies automatically. For manual downloads:"
                        }
                        (command("checksum command", &checksum_command(&delivery.sha256, &delivery.filename)))
                        p.dim { "macOS: replace " code { "sha256sum" } " with " code { "shasum -a 256" } "." }
                        (image_facts(image, &target_labels.join(", ")))
                    }
                }
            }
        }
    }
}

/// Says which environments a disk format is for.
fn format_hint(format: &str) -> &'static str {
    match format {
        "raw" => "Physical machines and custom tools",
        "qcow2" => "QEMU, OpenStack, Proxmox",
        "vmdk" => "VMware and vSphere",
        "vhd" => "Hyper-V",
        _ => "",
    }
}

fn checksum_command(sha256: &str, filename: &str) -> String {
    // Two spaces separate the digest from the name in checksum files.
    format!(
        "echo {} | sha256sum --check",
        shell_argument(&format!("{sha256}  {filename}"))
    )
}

/// Renders the delivery-aware download control for one system disk image.
///
/// Reused by both `/{slug}/-/images` and `/{slug}/-/packages/{name}` so
/// store-backed, private, and split-origin CDN registries always emit working
/// download links or verified CLI commands.
#[allow(clippy::too_many_arguments)]
pub(super) fn image_download_control(
    registry: &RegistryRecord,
    setup: &RegistrySetup,
    download_base: Option<&str>,
    hub_url: Option<&str>,
    package: &str,
    release: &str,
    platform: &str,
    format: &str,
    store_path: &str,
    delivery: &aos_registry_format::manifest::ImageDelivery,
) -> Html {
    if !store_path.is_empty() {
        return download_commands_parts(
            registry,
            setup,
            hub_url,
            package,
            release,
            platform,
            format,
            &delivery.architecture,
        );
    }
    if registry.visibility != "public" {
        return html! {
            a href=(format!("/-/images/{}/{}", registry.id, delivery.object_key))
                download=(delivery.filename) { "Download" }
        };
    }
    html! {
        @match download_base {
            Some(base) => a href=(format!("{}/{}", base.trim_end_matches('/'), delivery.object_key))
                download=(delivery.filename) { "Download" },
            None => span.dim { "route unavailable" },
        }
    }
}

/// Renders the way to fetch one image.
///
/// A store-backed image has no plain file to link, so it is downloaded with a
/// command that also verifies it. Direct release-surface images link directly
/// to the canonical registry surface for public registries, or through the
/// same-origin Hub control-image route for private registries.
fn download(image: &IndexedSystemImage, origin: &Origin<'_>) -> Html {
    image_download_control(
        origin.registry,
        origin.setup,
        origin.download_base,
        Some(origin.hub_url),
        &image.package,
        &image.release,
        &image.platform,
        &image.format,
        &image.store_path,
        &image.delivery,
    )
}

#[allow(clippy::too_many_arguments)]
fn download_commands_parts(
    registry: &RegistryRecord,
    setup: &RegistrySetup,
    hub_url: Option<&str>,
    package: &str,
    release: &str,
    platform: &str,
    format: &str,
    architecture: &str,
) -> Html {
    let mut hub_flags: Vec<(&str, &str)> = Vec::with_capacity(6);
    if let Some(hub_url) = hub_url.filter(|value| !value.is_empty()) {
        hub_flags.push(("hub", hub_url));
    }
    hub_flags.extend([
        ("registry", registry.slug.as_str()),
        ("package", package),
        ("release", release),
        ("architecture", architecture),
        ("format", format),
    ]);
    let hub_command = hub_flags.into_iter().fold(
        String::from("aos image download"),
        |command, (flag, value)| format!("{command} --{flag}={}", shell_argument(value)),
    );

    let pinned = setup.pinned(Some(release));
    let apm_command = pinned.add_command(false).map(|add| {
        format!(
            "{add}\n{} --format {}",
            pinned.package_command("image download", package),
            shell_argument(format)
        )
    });

    html! {
        (command("image download command", &hub_command))
        @if let Some(apm_command) = apm_command {
            details {
                summary { "Download with APM" }
                p { "Pins this release. Run on a host matching " code { (platform) } "." }
                (command("APM image download commands", &apm_command))
            }
        }
    }
}

#[cfg(test)]
fn download_commands(image: &IndexedSystemImage, origin: &Origin<'_>) -> Html {
    download_commands_parts(
        origin.registry,
        origin.setup,
        Some(origin.hub_url),
        &image.package,
        &image.release,
        &image.platform,
        &image.format,
        &image.delivery.architecture,
    )
}

fn image_facts(image: &IndexedSystemImage, targets: &str) -> Html {
    let delivery = &image.delivery;
    // An uncompressed file is the disk itself, so a second checksum would
    // only repeat the first.
    let compressed = !matches!(delivery.compression, ImageCompression::None);
    html! {
        table.image-facts aria-label=(format!("Details for {}", delivery.filename)) {
            tbody {
                tr { th scope="row" { "Target" } td { (targets) } }
                tr { th scope="row" { "File" } td { (delivery.filename) } }
                tr { th scope="row" { "SHA-256" } td { (hash(&delivery.sha256)) } }
                @if compressed {
                    tr { th scope="row" { "Uncompressed SHA-256" } td { (hash(&delivery.logical_disk_sha256)) } }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::fixtures::{anon, registry, setup};
    use super::*;

    fn indexed_image(format: &str, release: &str) -> IndexedSystemImage {
        use aos_registry_format::manifest::{
            ImageArtifactContractDocumentReference, ImageArtifactContractReference,
            ImageCompression, ImageDelivery, immutable_image_contract_object_key,
            immutable_image_object_key,
        };

        let (sha256, extension, media_type, targets) = match format {
            "raw" => (
                "a".repeat(64),
                "img.zst",
                "application/vnd.aos.disk-image.raw+zstd",
                vec![ImageTarget::BareMetal],
            ),
            "qcow2" => (
                "b".repeat(64),
                "qcow2",
                "application/vnd.aos.disk-image.qcow2",
                vec![ImageTarget::QemuKvm, ImageTarget::Openstack],
            ),
            other => panic!("unsupported image fixture {other}"),
        };
        let filename = format!("aos-{release}.{extension}");
        let info_sha256 = "c".repeat(64);
        IndexedSystemImage {
            package: "aos-system".into(),
            release: release.into(),
            platform: "x86_64-linux".into(),
            format: format.into(),
            store_path: format!("/nix/store/{}-aos-image", "0".repeat(32)),
            nar_hash: format!("sha256:{}", "0".repeat(52)),
            nar_size: 8192,
            delivery: ImageDelivery {
                schema_version: 1,
                release: release.into(),
                platform: "x86_64-linux".into(),
                architecture: "x86_64".into(),
                logical_image_id: "d".repeat(64),
                logical_disk_sha256: "a".repeat(64),
                filename: filename.clone(),
                object_key: immutable_image_object_key(&sha256, &filename),
                media_type: media_type.into(),
                compression: if format == "raw" {
                    ImageCompression::Zstd
                } else {
                    ImageCompression::None
                },
                byte_size: 4096,
                sha256: sha256.clone(),
                compatible_targets: targets,
                artifact_contract: ImageArtifactContractReference {
                    schema: "aos.test.boot-artifacts/v1".into(),
                    document: ImageArtifactContractDocumentReference {
                        filename: "image-info.json".into(),
                        object_key: immutable_image_contract_object_key(
                            &sha256,
                            &info_sha256,
                            "image-info.json",
                        ),
                        store_path: String::new(),
                        nar_hash: String::new(),
                        nar_size: 0,
                        media_type: "application/vnd.aos.image-info+json".into(),
                        byte_size: 512,
                        sha256: info_sha256,
                    },
                    artifacts: None,
                },
            },
        }
    }

    fn image_channels() -> Vec<ChannelSummary> {
        vec![
            ChannelSummary {
                name: "stable".into(),
                frontier: Some("2026.08".into()),
                partitions: vec![Some("2026.08".into()); 256],
            },
            ChannelSummary {
                name: "edge".into(),
                frontier: Some("2026.09".into()),
                partitions: vec![Some("2026.09".into()); 256],
            },
        ]
    }

    fn all_release_context() -> ReleaseContext {
        ReleaseContext::select(Vec::new(), None, Some("all"), true).unwrap()
    }

    #[test]
    fn images_are_discoverable_and_structured_filters_compose() {
        let images = vec![
            indexed_image("raw", "2026.08"),
            indexed_image("qcow2", "2026.09"),
        ];
        let channels = image_channels();
        let default = images_page(
            &registry(),
            None,
            &images,
            &channels,
            Some("https://download.example/demo"),
            "https://hub.example",
            &ImageBrowse::default(),
            &all_release_context(),
            Instant::now(),
            &anon(),
        );
        assert!(default.contains("aria-current=\"page\">Images"));
        assert!(default.contains("name=\"release\""));
        assert!(default.contains("name=\"channel\""));
        assert!(default.contains("name=\"architecture\""));
        assert!(default.contains("name=\"format\""));
        assert!(!default.contains("<select name=\"target\""));
        assert!(default.contains("class=\"target-picker\""));
        assert!(default.contains("class=\"catalog-filter-fields\""));
        assert!(default.contains("class=\"catalog-search\""));
        assert!(default.contains("class=\"image-summary\""));
        assert!(default.contains("class=\"image-facts\""));
        assert!(default.contains("<summary>Verify &amp; details</summary>"));
        assert!(default.contains("<th scope=\"row\">SHA-256</th>"));
        assert!(default.contains("class=\"hash-control\""));
        // Internal format and store paths mean nothing to someone downloading an image.
        assert!(!default.contains("aos.test.boot-artifacts/v1"));
        assert!(!default.contains("Store path"));
        assert!(default.contains(&format!("data-copy-value=\"{}\"", "a".repeat(64))));
        assert!(default.contains("aos-2026.08.img.zst"));
        assert!(default.contains("aos-2026.09.qcow2"));

        let filtered = images_page(
            &registry(),
            None,
            &images,
            &channels,
            Some("https://download.example/demo"),
            "https://hub.example",
            &ImageBrowse {
                page_number: 1,
                release: Some("2026.08"),
                channel: Some("stable"),
                architecture: Some("x86_64"),
                format: Some("raw"),
                target: Some("bare-metal"),
                query: Some("aos-system"),
            },
            &all_release_context(),
            Instant::now(),
            &anon(),
        );
        assert!(filtered.contains("aos-2026.08.img.zst"));
        assert!(!filtered.contains("aos-2026.09.qcow2"));
        assert!(filtered.contains("1 image · page 1 of 1"));
        assert!(filtered.contains("target=bare-metal\" aria-current=\"true\">Bare metal</a>"));
        assert!(filtered.contains("<input type=\"hidden\" name=\"target\" value=\"bare-metal\">"));
    }

    #[test]
    fn single_release_images_page_omits_channel_column() {
        let single_context = super::super::fixtures::release_context("2026.08");
        let images = vec![indexed_image("raw", "2026.08")];
        let html = images_page(
            &registry(),
            None,
            &images,
            &image_channels(),
            Some("https://download.example/demo"),
            "https://hub.example",
            &ImageBrowse::default(),
            &single_context,
            Instant::now(),
            &anon(),
        );
        assert!(!html.contains("<th scope=\"col\">Channel</th>"));
        assert!(html.contains("1 image · page 1 of 1"));
    }

    #[test]
    fn images_page_paginates_and_preserves_filters() {
        let images = (0..26)
            .map(|index| indexed_image("raw", &format!("release-{index:02}")))
            .collect::<Vec<_>>();
        let html = images_page(
            &registry(),
            None,
            &images,
            &image_channels(),
            Some("https://download.example/demo"),
            "https://hub.example",
            &ImageBrowse {
                page_number: 2,
                query: Some("aos-system"),
                ..ImageBrowse::default()
            },
            &all_release_context(),
            Instant::now(),
            &anon(),
        );

        assert!(html.contains("26 images"));
        assert!(html.contains("page 2 of 2"));
        assert!(html.contains("q=aos-system&amp;release=all&amp;page=1"));
        assert!(html.contains("aos-release-00.img.zst"));
        assert!(!html.contains("aos-release-25.img.zst"));
    }

    #[test]
    fn images_page_has_clear_empty_state_and_canonical_downloads() {
        let image = indexed_image("raw", "2026.08");
        let empty = images_page(
            &registry(),
            None,
            std::slice::from_ref(&image),
            &image_channels(),
            Some("https://download.example/demo"),
            "https://hub.example",
            &ImageBrowse {
                target: Some("qemu-kvm"),
                ..ImageBrowse::default()
            },
            &all_release_context(),
            Instant::now(),
            &anon(),
        );
        assert!(empty.contains("No matching images"));

        let mut private = registry();
        private.visibility = "private".into();
        let html = images_page(
            &private,
            None,
            &[image],
            &image_channels(),
            Some("https://download.example/demo"),
            "https://hub.example",
            &ImageBrowse::default(),
            &all_release_context(),
            Instant::now(),
            &anon(),
        );
        assert!(html.contains("Download with APM"));
        assert!(
            html.contains("apm image download aos-system --registry demo-2026.08 --format raw")
        );
        assert!(html.contains("--tag 2026.08"));
        assert!(html.contains("Pins this release."));
        assert!(html.contains("aos image download --hub=https://hub.example --registry=demo --package=aos-system --release=2026.08 --architecture=x86_64 --format=raw"));
        assert!(!html.contains("href=\"https://download.example/demo/images/sha256/"));
        assert!(!html.contains("access_token="));
        assert!(!html.contains("Authorization="));
    }

    #[test]
    fn image_commands_quote_metadata_before_html_escaping() {
        let mut image = indexed_image("raw", "release'$(touch unsafe)");
        image.package = "system<&>".into();
        let registry = registry();
        let setup = setup(&registry, "https://download.example/demo", &[]);
        let origin = Origin {
            registry: &registry,
            setup: &setup,
            download_base: None,
            hub_url: "https://hub.example",
        };
        let html = download_commands(&image, &origin).into_string();
        assert!(
            html.contains("--release='release'&quot;'&quot;'$(touch unsafe)'"),
            "{html}"
        );
        assert!(html.contains("--package='system&lt;&amp;&gt;'"));
        assert!(!html.contains("system<&>"));
    }

    #[test]
    fn images_page_respects_browse_release_filter_when_all_releases_context() {
        let context = all_release_context();
        let images = vec![
            indexed_image("raw", "2026.08"),
            indexed_image("qcow2", "2026.09"),
        ];
        let html = images_page(
            &registry(),
            None,
            &images,
            &[],
            Some("https://hub.example/demo"),
            "https://hub.example",
            &ImageBrowse {
                release: Some("2026.08"),
                ..ImageBrowse::default()
            },
            &context,
            Instant::now(),
            &anon(),
        );
        assert!(html.contains("aos-2026.08.img.zst"), "{html}");
        assert!(!html.contains("aos-2026.09.qcow2"), "{html}");
    }

    #[test]
    fn checksum_commands_quote_names_and_match_checksum_file_format() {
        assert_eq!(
            checksum_command("abc", "it's.img"),
            "echo 'abc  it'\"'\"'s.img' | sha256sum --check"
        );
    }

    #[test]
    fn canonical_release_direct_images_link_public_cdn_and_private_control_routes() {
        let mut image = indexed_image("raw", "2026.9.0-dev.1");
        image.store_path.clear();
        image.nar_hash.clear();
        image.nar_size = 0;
        image.delivery.schema_version = 3;
        image.delivery.filename = "aos.raw.zst".into();
        image.delivery.object_key =
            "releases/edge/2026.9.0-dev.1/images/server/x86_64-linux/raw".into();
        image.delivery.artifact_contract.schema = "aos.image.metadata/v2".into();
        image.delivery.artifact_contract.document.object_key =
            "releases/edge/2026.9.0-dev.1/images/server/x86_64-linux/metadata".into();

        let public_html = images_page(
            &registry(),
            None,
            std::slice::from_ref(&image),
            &[],
            Some("https://cdn.example/demo"),
            "https://hub.example",
            &ImageBrowse::default(),
            &all_release_context(),
            Instant::now(),
            &anon(),
        );
        assert!(public_html.contains(
            "href=\"https://cdn.example/demo/releases/edge/2026.9.0-dev.1/images/server/x86_64-linux/raw\""
        ));
        assert!(public_html.contains("download=\"aos.raw.zst\""));

        let mut private = registry();
        private.visibility = "private".into();
        let private_html = images_page(
            &private,
            None,
            &[image],
            &[],
            Some("https://cdn.example/demo"),
            "https://hub.example",
            &ImageBrowse::default(),
            &all_release_context(),
            Instant::now(),
            &anon(),
        );
        assert!(private_html.contains(&format!(
            "href=\"/-/images/{}/releases/edge/2026.9.0-dev.1/images/server/x86_64-linux/raw\"",
            private.id
        )));
    }

    #[test]
    fn prefixed_channel_assignments_match_bare_semver_images_and_filter() {
        let images = vec![indexed_image("qcow2", "2026.12.0-dev.1")];
        let channels = vec![ChannelSummary {
            name: "edge".into(),
            frontier: Some("release-2026.12.0-dev.1".into()),
            partitions: vec![Some("release-2026.12.0-dev.1".into()); 256],
        }];

        let html = images_page(
            &registry(),
            None,
            &images,
            &channels,
            Some("https://download.example/demo"),
            "https://hub.example",
            &ImageBrowse {
                channel: Some("edge"),
                ..ImageBrowse::default()
            },
            &all_release_context(),
            Instant::now(),
            &anon(),
        );
        assert!(html.contains("aos-2026.12.0-dev.1.qcow2"), "{html}");
        assert!(html.contains("/demo/-/channels/edge"), "{html}");
    }

    #[test]
    fn specific_release_ignores_stale_channel_filter_and_omits_data_live() {
        let single_context = super::super::fixtures::release_context("2026.09");
        let images = vec![indexed_image("qcow2", "2026.09")];
        // Even if a user arrived from `release=all&channel=stable` (where 2026.09 is NOT in stable),
        // switching to specific release 2026.09 must ignore `channel=stable` instead of hiding images.
        let html = images_page(
            &registry(),
            None,
            &images,
            &image_channels(),
            Some("https://download.example/demo"),
            "https://hub.example",
            &ImageBrowse {
                channel: Some("stable"),
                ..ImageBrowse::default()
            },
            &single_context,
            Instant::now(),
            &anon(),
        );
        assert!(html.contains("aos-2026.09.qcow2"), "{html}");
        assert!(!html.contains("No matching images"));
        assert!(!html.contains("data-live"));
        assert!(html.contains("action=\"/demo/-/images\""));
        // Release picker must not carry `channel=` across release switches.
        let picker_menu = html
            .split("class=\"release-menu\"")
            .nth(1)
            .unwrap()
            .split("</form>")
            .next()
            .unwrap();
        assert!(!picker_menu.contains("name=\"channel\""));
    }
}
