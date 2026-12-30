//! Storage provisioning plan validation and `systemd-repart` rendering.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context as _, Result, ensure};
use aos_fs::{AtomicWriteOptions, RegularReadOptions, read_regular_to_string, write_atomic};
use aos_storage_layout::{
    FALLBACK_LABEL, OPERATOR_LABEL, PENDING_LABEL, PartitionSpec, ProvisioningPlan, StoragePlan,
    assign_missing_partition_uuids, normalize_marker_uuid, validate_provisioning_plan,
};

use super::{
    Desired, DesiredPlan, PartitionTarget, ProvisioningRequest, REPART_DIR, REPART_TARGETS_FILE,
    SENTINEL_TYPE_GUID, STORAGE_PLAN_FILE,
};

const MAX_TARGET_INDEX_BYTES: usize = 64 * 1024;

pub(super) struct RenderedPlan {
    pub(super) directory: PathBuf,
}

pub(super) struct RenderedTarget {
    pub(super) device: String,
    pub(super) definitions: String,
}

/// Starts a transaction with a pending marker before any topology can change.
pub(super) fn render_pending(
    desired: &Desired,
    target: &str,
    scratch_root: &Path,
) -> Result<RenderedPlan> {
    render(desired, target, scratch_root, PENDING_LABEL)
}

pub(super) fn render(
    desired: &Desired,
    target: &str,
    scratch_root: &Path,
    marker_label: &str,
) -> Result<RenderedPlan> {
    validate_repart_plan(&desired.plan)?;
    let mut plan = shared_plan(&desired.plan);
    let digest =
        aos_core::Sha256Digest::of_canonical("aos.storage.provisioning-scratch/v1", &target)?;
    let directory = scratch_root.join(digest.hex());
    fs::create_dir_all(&directory).with_context(|| format!("creating {}", directory.display()))?;
    render_provisioning_plan(
        &directory,
        &mut plan,
        desired.plan.measured_boot,
        marker_label,
        &desired.plan.marker_uuid,
    )?;
    Ok(RenderedPlan { directory })
}

/// Renders one validated plan into private transient systemd-repart inputs.
pub(super) fn render_provisioning_plan(
    scratch_dir: &Path,
    plan: &mut ProvisioningPlan,
    measured_boot: bool,
    marker_label: &str,
    marker_uuid: &str,
) -> Result<Vec<PathBuf>> {
    validate_provisioning_plan(plan, measured_boot)?;
    ensure!(
        matches!(
            marker_label,
            PENDING_LABEL | OPERATOR_LABEL | FALLBACK_LABEL
        ),
        "unsupported provisioning marker label '{marker_label}'"
    );
    let marker_uuid = normalize_marker_uuid(marker_uuid)?;
    assign_missing_partition_uuids(plan, &marker_uuid);
    let topology = aos_storage_layout::topology::resolve_topology(plan, measured_boot)?;
    aos_storage_layout::topology::render_topology(scratch_dir, &topology)?;
    let plan_bytes = serde_json::to_vec_pretty(plan).context("serializing provisioning plan")?;
    write_atomic(
        &scratch_dir.join(STORAGE_PLAN_FILE),
        &plan_bytes,
        AtomicWriteOptions::new(),
    )
    .context("writing provisioning-plan.json")?;

    let root = scratch_dir.join(REPART_DIR);
    if root.exists() {
        fs::remove_dir_all(&root).with_context(|| format!("clearing {}", root.display()))?;
    }
    fs::create_dir_all(&root).with_context(|| format!("creating {}", root.display()))?;

    let mut groups: BTreeMap<&str, Vec<(&str, &PartitionSpec)>> = BTreeMap::new();
    for (name, partition) in &plan.storage.partitions {
        groups
            .entry(partition.device.as_deref().unwrap_or("root"))
            .or_default()
            .push((name, partition));
    }

    let mut targets = String::new();
    let mut written = Vec::new();
    let mut groups: Vec<_> = groups.into_iter().collect();
    // Commit the pending root-disk marker before another device can change.
    // A crash is then distinguishable from a never-started first boot.
    groups.sort_by_key(|(device, _)| (*device != "root", *device));
    for (index, (device, mut partitions)) in groups.into_iter().enumerate() {
        partitions.sort_by_key(|(name, partition)| (partition.grow, partition.priority, *name));
        let directory_name = format!("{index:04}");
        let directory = root.join(&directory_name);
        fs::create_dir_all(&directory)
            .with_context(|| format!("creating {}", directory.display()))?;
        targets.push_str(device);
        targets.push('\t');
        targets.push_str(&directory_name);
        targets.push('\n');

        for (position, (name, partition)) in partitions.into_iter().enumerate() {
            let path = directory.join(format!("{:04}-{name}.conf", position + 10));
            let format = if topology.members.contains(name) {
                None
            } else if let Some(volume) = topology.volumes.iter().find(|volume| {
                volume.name == name
                    && volume.source == aos_storage_layout::topology::VolumeSource::Partition
            }) {
                if volume.encryption == aos_storage_layout::topology::Encryption::None {
                    volume.filesystem.as_deref()
                } else {
                    None
                }
            } else {
                partition.format.as_deref()
            };
            let rendered = render_partition(partition, format);
            write_atomic(&path, rendered.as_bytes(), AtomicWriteOptions::new())
                .with_context(|| format!("writing {}", path.display()))?;
            written.push(path);
        }
        if device == "root" {
            let marker = directory.join("0000-aos-provisioning-marker.conf");
            let marker_body = format!(
                "[Partition]\nType={SENTINEL_TYPE_GUID}\nLabel={marker_label}\nUUID={marker_uuid}\nSizeMinBytes=1M\nSizeMaxBytes=1M\nPriority=1000000\n"
            );
            write_atomic(&marker, marker_body.as_bytes(), AtomicWriteOptions::new())
                .with_context(|| format!("writing {}", marker.display()))?;
            written.push(marker);
        }
    }
    write_atomic(
        &scratch_dir.join(REPART_TARGETS_FILE),
        targets.as_bytes(),
        AtomicWriteOptions::new(),
    )
    .context("writing repart target index")?;
    Ok(written)
}

fn render_partition(partition: &PartitionSpec, format: Option<&str>) -> String {
    let mut result = format!(
        "[Partition]\nType={}\nLabel={}\nSizeMinBytes={}\nWeight={}\nGrowFileSystem={}\n",
        partition.partition_type,
        partition.label,
        partition.size_min,
        partition.weight,
        if partition.grow_fs { "yes" } else { "no" },
    );
    if let Some(maximum) = partition.size_max.as_deref() {
        result.push_str(&format!("SizeMaxBytes={maximum}\n"));
    } else if !partition.grow {
        result.push_str(&format!("SizeMaxBytes={}\n", partition.size_min));
    }
    if let Some(format) = format {
        result.push_str(&format!("Format={format}\n"));
    }
    if let Some(uuid) = partition.uuid.as_deref() {
        result.push_str(&format!("UUID={uuid}\n"));
    }
    result
}

pub(super) fn shared_plan(plan: &DesiredPlan) -> ProvisioningPlan {
    let partitions = plan
        .partitions
        .iter()
        .map(|(name, partition)| {
            let device = match &partition.target {
                PartitionTarget::RootDisk => None,
                PartitionTarget::Device { path } => Some(path.clone()),
            };
            (
                name.clone(),
                PartitionSpec {
                    device,
                    label: partition.label.clone(),
                    partition_type: partition.partition_type.clone(),
                    size_min: partition.size_min.clone(),
                    size_max: partition.size_max.clone(),
                    weight: partition.weight,
                    format: partition.format.clone(),
                    encryption: partition.encryption.clone(),
                    uuid: partition.uuid.clone(),
                    grow: partition.grow,
                    grow_fs: partition.grow_fs,
                    priority: partition.priority,
                },
            )
        })
        .collect();
    ProvisioningPlan {
        schema: "aos.provisioning-plan/v1".into(),
        storage: StoragePlan {
            partitions,
            arrays: plan.arrays.clone(),
            swap: None,
        },
    }
}

pub(super) fn rendered_targets(
    rendered: &RenderedPlan,
    root_disk: &str,
) -> Result<Vec<RenderedTarget>> {
    let index = read_regular_to_string(
        &rendered.directory.join(REPART_TARGETS_FILE),
        RegularReadOptions::nofollow(MAX_TARGET_INDEX_BYTES),
    )
    .context("reading rendered target index")?;
    let mut targets = Vec::new();
    for line in index.lines() {
        let (device, directory) = line
            .split_once('\t')
            .context("rendered target index is malformed")?;
        let device = if device == "root" { root_disk } else { device };
        validate_device_path(device)?;
        targets.push(RenderedTarget {
            device: device.into(),
            definitions: rendered
                .directory
                .join(REPART_DIR)
                .join(directory)
                .to_string_lossy()
                .into_owned(),
        });
    }
    ensure!(!targets.is_empty(), "rendered target index is empty");
    Ok(targets)
}

pub(super) fn validate_desired(desired: &Desired) -> Result<()> {
    validate_request(&desired.request)?;
    ensure!(
        desired.request.measured_boot == desired.plan.measured_boot,
        "provisioning plan measured-boot policy differs from the admitted request"
    );
    ensure!(
        desired.plan.schema == "aos.storage.provisioning-plan/v1",
        "unsupported storage-provisioning plan schema"
    );
    normalize_marker_uuid(&desired.plan.marker_uuid)?;
    validate_repart_plan(&desired.plan)?;
    validate_provisioning_plan(&shared_plan(&desired.plan), desired.plan.measured_boot)
}

pub(super) fn validate_repart_plan(plan: &DesiredPlan) -> Result<()> {
    for (name, partition) in &plan.partitions {
        ensure!(
            !matches!(
                partition.label.as_str(),
                "root-a"
                    | "root-b"
                    | "root-a-hash"
                    | "root-b-hash"
                    | "esp"
                    | "ESP"
                    | PENDING_LABEL
                    | OPERATOR_LABEL
                    | FALLBACK_LABEL
            ),
            "partition label '{}' is reserved or protected",
            partition.label
        );
        if let PartitionTarget::Device { path } = &partition.target {
            let device_name = path.strip_prefix("/dev/disk/by-id/").unwrap_or_default();
            ensure!(
                !device_name.is_empty() && !device_name.contains('/'),
                "partition '{name}' device must use one /dev/disk/by-id identity"
            );
        }

        validate_repart_partition_type(&partition.partition_type)?;
        ensure!(
            matches!(
                partition.format.as_deref(),
                None | Some("ext4" | "xfs" | "vfat" | "swap")
            ),
            "partition '{name}' uses a format unsupported by systemd-repart"
        );
        ensure!(
            (partition.partition_type == "swap") == (partition.format.as_deref() == Some("swap")),
            "partition '{name}' must use type = \"swap\" exactly when format = \"swap\""
        );
    }
    Ok(())
}

fn validate_repart_partition_type(value: &str) -> Result<()> {
    if matches!(value, "linux-generic" | "linux-raid" | "swap") {
        return Ok(());
    }

    let lower = value.to_ascii_lowercase();
    ensure!(
        lower != SENTINEL_TYPE_GUID
            && !matches!(
                lower.as_str(),
                "root"
                    | "root-a"
                    | "root-b"
                    | "root-verity"
                    | "root-verity-sig"
                    | "var"
                    | "esp"
                    | "xbootldr"
                    | "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
                    | "4f68bce3-e8cd-4db1-96e7-fbcaf984b709"
                    | "b921b045-1df0-41c3-af44-4c6f280d3fae"
                    | "44479540-f297-41b2-9af7-d131d5f0458a"
                    | "72ec70a6-cf74-40e6-bd49-4bda08e8f224"
                    | "2c7357ed-ebd2-46d9-aec1-23d437ec2bf5"
                    | "df3300ce-d69f-4c92-978c-9bfb0f38d820"
                    | "d13c5d3b-b5d1-422a-b29f-9454fdc89d76"
                    | "b6ed5582-440b-4209-b8da-5ff7c419ea3d"
                    | "41092b05-9fc8-4523-994f-2def0408b176"
            ),
        "partition type '{value}' is reserved or protected"
    );
    normalize_marker_uuid(value).context("raw partition type GUID")?;
    Ok(())
}

fn validate_request(request: &ProvisioningRequest) -> Result<()> {
    ensure!(
        !request.name.is_empty() && request.name.len() <= 128,
        "storage-provisioning request name is invalid"
    );
    validate_device_path(&request.root_device)?;
    ensure!(
        request.policy.initialize == "if-unprovisioned"
            && request.policy.committed_divergence == "require-factory-reset",
        "unsupported storage-provisioning policy"
    );
    Ok(())
}

pub(super) fn validate_device_path(value: &str) -> Result<()> {
    let path = Path::new(value);
    ensure!(path.is_absolute(), "storage device path is not absolute");
    ensure!(
        path.components()
            .all(|part| matches!(part, Component::RootDir | Component::Normal(_))),
        "storage device path is not normalized"
    );
    Ok(())
}
