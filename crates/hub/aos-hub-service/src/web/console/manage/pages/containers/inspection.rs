//! What is inside one exact image, and who vouches for it.

use aos_hub_api as pb;
use maud::{Html, html};

use super::super::Page;
use super::{count, image_href, load_repository, pull_commands, repository_href, short, size};
use crate::service::RpcError;
use crate::web::console::manage::cx::{Cx, PAGE_SIZE, collect};
use crate::web::console::manage::problem::PageError;
use crate::web::console::manage::ui::{self, Tone};

/// Shows one image by its digest.
pub(super) async fn page(cx: &Cx) -> Result<Page, PageError> {
    let repository = load_repository(cx, cx.query.get("repository")).await?;
    let name = repository.repository.as_str();
    let digest = cx.query.get("digest");
    let release = cx.query.get("release");
    let registry = cx.registry_slug()?;
    let manifest = cx
        .svc
        .get_container_manifest(
            cx.auth(),
            pb::GetContainerManifestRequest {
                registry: registry.to_string(),
                repository: name.to_string(),
                digest: digest.to_string(),
            },
        )
        .await?
        .manifest
        .ok_or(PageError::NotFound)?;

    let platforms = platforms(cx, name, digest).await?;
    let layers = layers(cx, name, digest, &platforms).await?;
    let referrers = referrers(cx, name, digest).await?;
    let evidence = provenance(cx, name, digest, release).await?;

    let body = html! {
        p { a href=(repository_href(cx, name)) { (name) } }
        (ui::facts(&[
            ("Digest", ui::hash(&manifest.digest)),
            ("Kind", html! { (kind(&manifest)) }),
            ("Contains", html! { (contents(&manifest)) }),
            ("Added", ui::time(manifest.created_at)),
            ("Attached to", html! {
                @if manifest.subject_digest.is_empty() { span.dim { "Nothing" } }
                @else { a href=(image_href(cx, name, &manifest.subject_digest, "")) { code { (short(&manifest.subject_digest)) } } }
            }),
        ]))
        (ui::section("Pull this image", "", pull_commands(&repository.distribution_reference, None, Some(digest))))
        (ui::section("Who vouches for it", "A signed release records exactly what an image was built from.", evidence))
        (ui::section("Kinds of machine", "One image can hold a version for each processor and operating system.", platform_table(cx, name, &platforms)))
        (ui::section("Layers", "An image is a stack of layers. Layers shared with other images are stored only once.", layer_tables(&platforms, &layers, digest)))
        (ui::section("Attachments", "Signatures, build records, and other files that refer to this image.", referrer_table(cx, name, &referrers)))
        details.technical {
            summary { "Technical details" }
            (ui::facts(&[
                ("Media type", html! { code { (manifest.media_type) } }),
                ("Manifest size", html! { (size(manifest.byte_size)) }),
                ("Configuration", ui::hash(&manifest.config_digest)),
            ]))
            @if has_content(&manifest.annotations_json) {
                h3 { "Annotations" }
                (json(&manifest.annotations_json))
            }
        }
    };
    Ok(Page::new(format!("Image {}", short(digest)), body))
}

fn kind(manifest: &pb::ContainerManifest) -> String {
    if !manifest.artifact_type.is_empty() {
        format!("Attachment ({})", manifest.artifact_type)
    } else if manifest.child_count > 0 {
        "Image for several kinds of machine".to_string()
    } else {
        "Image for one kind of machine".to_string()
    }
}

fn contents(manifest: &pb::ContainerManifest) -> String {
    if manifest.child_count > 0 {
        count(manifest.child_count.into(), "image", "images")
    } else {
        count(manifest.layer_count.into(), "layer", "layers")
    }
}

async fn platforms(
    cx: &Cx,
    repository: &str,
    digest: &str,
) -> Result<Vec<pb::ContainerPlatform>, PageError> {
    let registry = cx.registry_slug()?;
    Ok(collect(|page_token| async move {
        cx.svc
            .list_container_platforms(
                cx.auth(),
                pb::ListContainerPlatformsRequest {
                    registry: registry.to_string(),
                    repository: repository.to_string(),
                    root_digest: digest.to_string(),
                    page_size: PAGE_SIZE,
                    page_token,
                },
            )
            .await
            .map(|page| (page.platforms, page.next_page_token))
    })
    .await?)
}

/// Loads the layers of every contained image, or of the image itself.
async fn layers(
    cx: &Cx,
    repository: &str,
    root: &str,
    platforms: &[pb::ContainerPlatform],
) -> Result<Vec<pb::ContainerLayer>, PageError> {
    let registry = cx.registry_slug()?;
    let mut manifests: Vec<&str> = platforms
        .iter()
        .map(|platform| platform.manifest_digest.as_str())
        .collect();
    if manifests.is_empty() {
        manifests.push(root);
    }

    let mut layers = Vec::new();
    for manifest in manifests {
        layers.extend(
            collect(|page_token| async move {
                cx.svc
                    .list_container_layers(
                        cx.auth(),
                        pb::ListContainerLayersRequest {
                            registry: registry.to_string(),
                            repository: repository.to_string(),
                            manifest_digest: manifest.to_string(),
                            page_size: PAGE_SIZE,
                            page_token,
                            root_digest: root.to_string(),
                        },
                    )
                    .await
                    .map(|page| (page.layers, page.next_page_token))
            })
            .await?,
        );
    }
    Ok(layers)
}

async fn referrers(
    cx: &Cx,
    repository: &str,
    digest: &str,
) -> Result<Vec<pb::ContainerReferrer>, PageError> {
    let registry = cx.registry_slug()?;
    Ok(collect(|page_token| async move {
        cx.svc
            .list_container_referrers(
                cx.auth(),
                pb::ListContainerReferrersRequest {
                    registry: registry.to_string(),
                    repository: repository.to_string(),
                    subject_digest: digest.to_string(),
                    artifact_type: String::new(),
                    page_size: PAGE_SIZE,
                    page_token,
                },
            )
            .await
            .map(|page| (page.referrers, page.next_page_token))
    })
    .await?)
}

fn platform_name(platform: &pb::ContainerPlatform) -> String {
    let mut name = format!("{}/{}", platform.operating_system, platform.architecture);
    if !platform.variant.is_empty() {
        name.push('/');
        name.push_str(&platform.variant);
    }
    name
}

fn platform_table(cx: &Cx, repository: &str, platforms: &[pb::ContainerPlatform]) -> Html {
    let rows: Vec<_> = platforms
        .iter()
        .map(|platform| {
            vec![
                html! {
                    (platform_name(platform))
                    @if !platform.aos_system.is_empty() { small { "AOS system " (platform.aos_system) } }
                    @if !platform.os_version.is_empty() { small { "Version " (platform.os_version) } }
                    @if !platform.os_features.is_empty() { small { "Needs " (platform.os_features.join(", ")) } }
                },
                html! { (size(platform.compressed_byte_size)) small { (size(platform.unpacked_byte_size)) " unpacked" } },
                html! { (platform.layer_count) },
                html! { a href=(image_href(cx, repository, &platform.manifest_digest, "")) { code { (short(&platform.manifest_digest)) } } },
                html! { @if has_content(&platform.config_json) {
                    details { summary { "Show" } (json(&platform.config_json)) }
                } },
            ]
        })
        .collect();
    ui::table(
        "Kinds of machine",
        &["Machine", "Download size", "Layers", "Image", "Settings"],
        &rows,
        html! { p.dim { "This image doesn't list separate machine types." } },
    )
}

fn layer_tables(
    platforms: &[pb::ContainerPlatform],
    layers: &[pb::ContainerLayer],
    root: &str,
) -> Html {
    let groups: Vec<(String, &str)> = if platforms.is_empty() {
        vec![(String::new(), root)]
    } else {
        platforms
            .iter()
            .map(|platform| (platform_name(platform), platform.manifest_digest.as_str()))
            .collect()
    };
    html! {
        @for (label, manifest) in &groups {
            @let rows: Vec<_> = layers.iter().filter(|layer| layer.manifest_digest == *manifest).map(layer_row).collect();
            @if !label.is_empty() { h3 { (label) } }
            (ui::table("Layers", &["Layer", "Size", "Shared", "Digest"], &rows, html! { p.dim { "The Hub lists layers only for images that belong to a signed release." } }))
        }
    }
}

fn layer_row(layer: &pb::ContainerLayer) -> Vec<Html> {
    vec![
        html! {
            (layer.ordinal + 1)
            @if !layer.closure_group.is_empty() { small { (layer.closure_group) } }
        },
        html! { (size(layer.compressed_byte_size)) small { (size(layer.unpacked_byte_size)) " unpacked" } },
        html! {
            @if layer.shared_repository_count > 1 { "In " (layer.shared_repository_count) " repositories" }
            @else { span.dim { "Only here" } }
        },
        html! {
            (ui::hash(&layer.digest))
            details.technical { summary { "More" } p { "Unpacked digest " (ui::hash(&layer.diff_id)) } p { code { (layer.media_type) } } }
        },
    ]
}

fn referrer_table(cx: &Cx, repository: &str, referrers: &[pb::ContainerReferrer]) -> Html {
    let rows: Vec<_> = referrers
        .iter()
        .map(|referrer| {
            let kind = if referrer.artifact_type.is_empty() {
                &referrer.media_type
            } else {
                &referrer.artifact_type
            };
            vec![
                html! { a href=(image_href(cx, repository, &referrer.digest, "")) { (kind) } },
                ui::status(&referrer.verification),
                html! { (size(referrer.byte_size)) },
                html! { (ui::time(referrer.created_at)) },
                html! { @if has_content(&referrer.annotations_json) {
                    details { summary { "Show" } (json(&referrer.annotations_json)) }
                } },
            ]
        })
        .collect();
    ui::table(
        "Attachments",
        &["Kind", "Check", "Size", "Added", "Annotations"],
        &rows,
        html! { p.dim { "Nothing is attached to this image." } },
    )
}

/// Looks up the signed release that contains the image.
async fn provenance(
    cx: &Cx,
    repository: &str,
    digest: &str,
    release: &str,
) -> Result<Html, PageError> {
    let lookup = html! {
        form.action-form method="get" {
            input type="hidden" name="repository" value=(repository);
            input type="hidden" name="digest" value=(digest);
            div.field {
                label.field-label for="image-release" { "Release" }
                input.input id="image-release" name="release" value=(release) placeholder="2026.08.1" required;
            }
            div.form-actions { button.button.secondary type="submit" { "Check release" } }
        }
    };
    if release.is_empty() {
        return Ok(html! {
            p { "Enter a release to check that it really contains this image. Images that someone pushed by hand don't belong to one." }
            (lookup)
        });
    }
    let result = cx
        .svc
        .get_container_provenance(
            cx.auth(),
            pb::GetContainerProvenanceRequest {
                registry: cx.registry_slug()?.to_string(),
                repository: repository.to_string(),
                root_digest: digest.to_string(),
                release: release.to_string(),
            },
        )
        .await;
    let provenance = match result {
        Ok(response) => response.provenance.unwrap_or_default(),
        Err(RpcError::NotFound(_)) => {
            return Ok(html! {
                (ui::note(Tone::Warn, "No signed record", html! {
                    p { "Release " (release) " doesn't vouch for this image. Check the release name." }
                }))
                (lookup)
            });
        }
        Err(error) => return Err(error.into()),
    };
    let members: Vec<_> = provenance
        .closure_members
        .iter()
        .map(|member| {
            vec![
                html! { code { (member.store_path) } @if member.direct { small { "Included directly" } } },
                html! { (size(member.nar_size)) },
                ui::hash(&member.layer_digest),
                ui::hash(&member.nar_hash),
            ]
        })
        .collect();
    let evidence: Vec<_> = provenance
        .evidence
        .iter()
        .map(|item| {
            vec![
                html! { (ui::humanize(&item.kind)) small { (item.media_type) } },
                ui::status(&item.verification),
                ui::hash(&item.digest),
            ]
        })
        .collect();
    let slug = cx.registry_slug()?;
    Ok(html! {
        (ui::facts(&[
            ("Release", html! { a href=(format!("/{slug}/-/releases/{}", provenance.release)) { (provenance.release) } }),
            ("Channel", html! { @if provenance.channel.is_empty() { span.dim { "None" } } @else { (provenance.channel) } }),
            ("Built from package", html! { (provenance.package) }),
            ("Signature", ui::status(&provenance.verification)),
            ("Checked", ui::time(provenance.verified_at)),
        ]))
        details.technical {
            summary { "Software inside (" (count(u64::try_from(members.len()).unwrap_or(u64::MAX), "item", "items")) ")" }
            (ui::table("Software inside", &["Item", "Size", "Layer", "Contents hash"], &members, html! { p.dim { "None listed." } }))
        }
        details.technical {
            summary { "Signed evidence" }
            (ui::facts(&[
                ("Release signature", ui::hash(&provenance.signed_release_root)),
                ("Catalog", ui::hash(&provenance.catalog_digest)),
            ]))
            (ui::table("Signed evidence", &["Kind", "Check", "Digest"], &evidence, html! { p.dim { "None listed." } }))
        }
    })
}

/// Whether a JSON document says anything worth showing.
fn has_content(json: &str) -> bool {
    !matches!(json.trim(), "" | "{}" | "null")
}

fn json(text: &str) -> Html {
    let pretty = serde_json::from_str::<serde_json::Value>(text)
        .and_then(|value| serde_json::to_string_pretty(&value))
        .unwrap_or_else(|_| text.to_string());
    html! { pre tabindex="0" { code { (pretty) } } }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn platforms_are_named_the_way_container_tools_do() {
        let mut platform = pb::ContainerPlatform {
            operating_system: "linux".into(),
            architecture: "arm64".into(),
            ..Default::default()
        };
        assert_eq!(platform_name(&platform), "linux/arm64");
        platform.variant = "v8".into();
        assert_eq!(platform_name(&platform), "linux/arm64/v8");
    }

    #[test]
    fn empty_annotations_are_not_shown() {
        assert!(!has_content(" {} "));
        assert!(has_content(r#"{"a":"b"}"#));
    }
}
