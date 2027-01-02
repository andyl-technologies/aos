//! Adapts authenticated APM image catalogs to the common CLI rendering contract.

use anyhow::{Result, bail};
use aos_cli_ui::output::Printer;
use aos_hub_client::hub_types::{ImageInfo, SystemImage};
use aos_package_manager::images::{ImageSelection, VerifiedRegistryImage};
use aos_registry_client::config::ApmConfig;
use aos_registry_client::types::ProfileScope;
use aos_registry_format::consumer::{ImageCompression, ImageTarget};

use crate::cli::ImageSelectionArgs;

pub(super) async fn images(
    selection: &ImageSelectionArgs,
    resolve: bool,
    printer: &Printer,
) -> Result<Vec<SystemImage>> {
    let scope = if selection.system {
        aos_package_manager::environment::RuntimeRequirement::AosRoot.validate()?;
        ProfileScope::System
    } else {
        ProfileScope::User
    };
    let config = ApmConfig::load(scope)?;
    let request = ImageSelection {
        registry: selection.registry.clone(),
        release: selection.release.clone(),
        channel: selection.channel.clone(),
        package: selection.package.clone(),
        architecture: selection.architecture.clone(),
        format: selection.format.clone(),
        target: selection.target.clone(),
    };
    let images = aos_package_manager::images::list(&config, &request, printer).await?;
    let images = if resolve {
        vec![resolve_matching_image(images, selection.format.is_none())?]
    } else {
        images
    };
    Ok(images
        .into_iter()
        .map(|image| message(image, selection.channel.as_deref()))
        .collect())
}

fn resolve_matching_image(
    mut images: Vec<VerifiedRegistryImage>,
    format_omitted: bool,
) -> Result<VerifiedRegistryImage> {
    match images.len() {
        0 => bail!("no image matches the selected registry and filters"),
        1 => Ok(images.remove(0)),
        _ => {
            if format_omitted && let Some(index) = canonical_non_xz_index(&images) {
                return Ok(images.swap_remove(index));
            }
            bail!(
                "image selection is ambiguous; specify package, release, architecture, format, or target"
            );
        }
    }
}

fn canonical_non_xz_index(candidates: &[VerifiedRegistryImage]) -> Option<usize> {
    let mut base_indices = candidates
        .iter()
        .enumerate()
        .filter(|(_, image)| !image.image.format.ends_with("-xz"))
        .map(|(index, _)| index);
    let base_index = base_indices.next()?;
    if base_indices.next().is_some() {
        return None;
    }

    let base = &candidates[base_index];
    let all_pair_with_base = candidates.iter().all(|candidate| {
        candidate.package == base.package
            && candidate.image.delivery.release == base.image.delivery.release
            && candidate.image.delivery.platform == base.image.delivery.platform
            && (candidate.image.format == base.image.format
                || candidate.image.format.strip_suffix("-xz") == Some(base.image.format.as_str()))
    });
    all_pair_with_base.then_some(base_index)
}

fn message(verified: VerifiedRegistryImage, channel: Option<&str>) -> SystemImage {
    let image = verified.image;
    let delivery = image.delivery;
    let contract_schema = delivery.artifact_contract.schema.clone();
    SystemImage {
        package: verified.package,
        release: delivery.release,
        channel: channel.unwrap_or_default().to_string(),
        platform: delivery.platform,
        architecture: delivery.architecture,
        format: image.format,
        logical_image_id: delivery.logical_image_id,
        filename: delivery.filename,
        download_url: String::new(),
        media_type: delivery.media_type,
        compression: match delivery.compression {
            ImageCompression::None => "none",
            ImageCompression::Zstd => "zstd",
            ImageCompression::Xz => "xz",
        }
        .to_string(),
        byte_size: delivery.byte_size,
        sha256: delivery.sha256,
        compatible_targets: delivery
            .compatible_targets
            .into_iter()
            .map(|target| {
                match target {
                    ImageTarget::BareMetal => "bare-metal",
                    ImageTarget::QemuKvm => "qemu-kvm",
                    ImageTarget::Openstack => "openstack",
                    ImageTarget::Vmware => "vmware",
                    ImageTarget::HyperV => "hyper-v",
                }
                .to_string()
            })
            .collect(),
        boot_verification: format!("provider-contract:{contract_schema}"),
        object_key: delivery.object_key,
        image_info: Some(ImageInfo {
            filename: delivery.artifact_contract.document.filename,
            download_url: String::new(),
            object_key: delivery.artifact_contract.document.object_key,
            media_type: delivery.artifact_contract.document.media_type,
            byte_size: delivery.artifact_contract.document.byte_size,
            sha256: delivery.artifact_contract.document.sha256,
            store_path: delivery.artifact_contract.document.store_path,
            nar_hash: delivery.artifact_contract.document.nar_hash,
            nar_size: delivery.artifact_contract.document.nar_size,
        }),
        logical_disk_sha256: delivery.logical_disk_sha256,
        rootfs_sha256: String::new(),
        uki: None,
        release_verification: "verified".to_string(),
        store_path: image.store_path,
        nar_hash: image.nar_hash,
        nar_size: image.nar_size,
        cache_urls: verified.cache_urls,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aos_registry_format::manifest::{
        ImageArtifactContractDocumentReference, ImageArtifactContractReference, ImageDelivery,
        SysrootImageEntry,
    };

    fn verified_image(package: &str, platform: &str, format: &str) -> VerifiedRegistryImage {
        VerifiedRegistryImage {
            package: package.to_string(),
            registry_commit: "0".repeat(40),
            image: SysrootImageEntry {
                format: format.to_string(),
                store_path: String::new(),
                nar_hash: String::new(),
                nar_size: 0,
                delivery: ImageDelivery {
                    schema_version: 3,
                    release: "2026.08".to_string(),
                    platform: platform.to_string(),
                    architecture: if platform.starts_with("aarch64") {
                        "aarch64".to_string()
                    } else {
                        "x86_64".to_string()
                    },
                    logical_image_id: "b".repeat(64),
                    logical_disk_sha256: "a".repeat(64),
                    filename: format!("aos.{format}"),
                    object_key: format!(
                        "releases/edge/2026.08/images/{package}/{platform}/{format}"
                    ),
                    media_type: "application/octet-stream".to_string(),
                    compression: if format.ends_with("-xz") {
                        ImageCompression::Xz
                    } else {
                        ImageCompression::None
                    },
                    byte_size: 10,
                    sha256: "c".repeat(64),
                    compatible_targets: vec![ImageTarget::QemuKvm],
                    artifact_contract: ImageArtifactContractReference {
                        schema: "aos.image.metadata/v2".to_string(),
                        document: ImageArtifactContractDocumentReference {
                            filename: "image-info.json".to_string(),
                            object_key: format!(
                                "releases/edge/2026.08/images/{package}/{platform}/metadata"
                            ),
                            media_type: "application/vnd.aos.image-info+json".to_string(),
                            byte_size: 20,
                            sha256: "d".repeat(64),
                            store_path: String::new(),
                            nar_hash: String::new(),
                            nar_size: 0,
                        },
                        artifacts: None,
                    },
                },
            },
            cache_urls: Vec::new(),
        }
    }

    #[test]
    fn target_only_resolution_selects_canonical_encoding_over_xz_pair() {
        let resolved = resolve_matching_image(
            vec![
                verified_image("server", "x86_64-linux", "qcow2"),
                verified_image("server", "x86_64-linux", "qcow2-xz"),
            ],
            true,
        )
        .unwrap();
        assert_eq!(resolved.image.format, "qcow2");
    }

    #[test]
    fn target_only_resolution_fails_closed_on_cross_platform_or_package_ambiguity() {
        assert!(
            resolve_matching_image(
                vec![
                    verified_image("server", "x86_64-linux", "qcow2"),
                    verified_image("server", "aarch64-linux", "qcow2-xz"),
                ],
                true,
            )
            .is_err()
        );
        assert!(
            resolve_matching_image(
                vec![
                    verified_image("server", "x86_64-linux", "qcow2"),
                    verified_image("desktop", "x86_64-linux", "qcow2-xz"),
                ],
                true,
            )
            .is_err()
        );
        assert!(
            resolve_matching_image(
                vec![
                    verified_image("server", "x86_64-linux", "raw"),
                    verified_image("server", "x86_64-linux", "qcow2-xz"),
                ],
                true,
            )
            .is_err()
        );
    }
}
