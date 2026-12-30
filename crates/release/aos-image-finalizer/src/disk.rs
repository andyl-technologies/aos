//! Canonical GPT disk and deterministic EFI System Partition construction.

use std::fs;
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use serde::{Deserialize, Serialize};

use crate::assembly::UnsignedImageAssemblyV1;
use crate::filesystem::normalize_tree_times;
use crate::finalize::PreparedFilesystemsV1;
use crate::io_util::{copy_new, path_text, write_new};
use crate::tools::PinnedTool;
use crate::uki::SignedEfiArtifactsV1;

const FAT_EPOCH_SECONDS: i64 = 315_532_800;
const MAX_SFDISK_OUTPUT_BYTES: u64 = 1024 * 1024;

/// Exact finalized disk geometry, expressed in logical sectors.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FinalDiskLayoutV1 {
    /// Total logical sectors including GPT headroom.
    pub disk_sectors: u64,
    /// ESP start.
    pub esp_start: u64,
    /// ESP length.
    pub esp_sectors: u64,
    /// Slot-A root start.
    pub root_a_start: u64,
    /// Slot-A/root-slot length.
    pub root_sectors: u64,
    /// Slot-A verity start.
    pub root_a_hash_start: u64,
    /// Verity-slot length.
    pub hash_sectors: u64,
    /// Slot-B root start.
    pub root_b_start: u64,
    /// Slot-B verity start.
    pub root_b_hash_start: u64,
}

/// Canonical logical disk plus its independently checked geometry.
#[derive(Debug)]
pub struct LogicalDiskV1 {
    /// Exact uncompressed GPT disk bytes.
    pub path: PathBuf,
    /// Verified partition geometry.
    pub layout: FinalDiskLayoutV1,
    /// Exact deterministic FAT32 ESP bytes used in the disk.
    pub esp: PathBuf,
}

#[derive(Deserialize)]
struct SfdiskDocument {
    partitiontable: SfdiskTable,
}

#[derive(Deserialize)]
struct SfdiskTable {
    label: String,
    id: String,
    unit: String,
    partitions: Vec<SfdiskPartition>,
}

#[derive(Deserialize)]
struct SfdiskPartition {
    start: u64,
    size: u64,
    #[serde(rename = "type")]
    type_guid: String,
    uuid: String,
    name: String,
}

/// Builds the canonical ESP and sparse logical A/B GPT disk.
///
/// Slot A is populated as the initial known-good system. Slot B remains all
/// zeroes until the first transactional update, matching runtime staging
/// semantics; both normal/recovery UKIs remain separately publishable.
///
/// # Errors
///
/// Returns an error for geometry overflow, content exceeding a partition,
/// unsafe existing output, FAT/GPT tool failure, or independently observed
/// GPT identity that differs from the captured recipe.
pub async fn build_logical_disk(
    assembly: &UnsignedImageAssemblyV1,
    prepared: &PreparedFilesystemsV1,
    efi: &SignedEfiArtifactsV1,
    work: &Path,
    mkfs_vfat: &PinnedTool,
    mcopy: &PinnedTool,
    sfdisk: &PinnedTool,
) -> Result<LogicalDiskV1> {
    let output = work.join("disk-output");
    let esp_tree = work.join("esp-tree");
    tokio::fs::create_dir(&output).await?;
    tokio::fs::create_dir(&esp_tree).await?;

    stage_esp_tree(assembly, efi, &esp_tree).await?;

    let layout = FinalDiskLayoutV1::derive(assembly)?;
    let esp = build_esp_image(assembly, &layout, &esp_tree, &output, mkfs_vfat, mcopy).await?;
    let (disk, disk_bytes) = initialize_gpt_disk(assembly, &layout, &output, sfdisk).await?;
    populate_and_verify_partitions(&disk, &esp, prepared, &layout).await?;

    verify_partition_table(sfdisk, &disk, assembly, &layout).await?;
    require_exact_size(&disk, disk_bytes, "logical disk").await?;
    Ok(LogicalDiskV1 {
        path: disk,
        layout,
        esp,
    })
}

async fn stage_esp_tree(
    assembly: &UnsignedImageAssemblyV1,
    efi: &SignedEfiArtifactsV1,
    esp_tree: &Path,
) -> Result<()> {
    let esp_tree_for_stage = esp_tree.to_path_buf();
    let esp_stage_inputs = EspStageInputs {
        version: assembly.version.clone(),
        fallback_filename: assembly.layout.efi_filenames.fallback.clone(),
        systemd_boot_filename: assembly.layout.efi_filenames.systemd_boot.clone(),
        normal_uki_filename: assembly.layout.efi_filenames.normal_uki.clone(),
        loader_timeout_seconds: assembly.layout.loader_timeout_seconds,
        bootloader: efi.bootloader.clone(),
        uki_a: efi.uki_a.clone(),
        measurement_a: efi.measurement_a.measurement.clone(),
        measurement_a_sig: efi.measurement_a.signature.clone(),
        recovery_uki_a: efi.recovery_uki_a.clone(),
        recovery_uki_b: efi.recovery_uki_b.clone(),
    };
    tokio::task::spawn_blocking(move || -> Result<()> {
        populate_esp_tree(&esp_stage_inputs, &esp_tree_for_stage)?;
        normalize_tree_times(&esp_tree_for_stage, FAT_EPOCH_SECONDS)
    })
    .await
    .context("joining ESP staging worker")?
}

async fn build_esp_image(
    assembly: &UnsignedImageAssemblyV1,
    layout: &FinalDiskLayoutV1,
    esp_tree: &Path,
    output: &Path,
    mkfs_vfat: &PinnedTool,
    mcopy: &PinnedTool,
) -> Result<PathBuf> {
    let esp = output.join("esp.fat");
    let esp_bytes = sectors_to_bytes(layout.esp_sectors, assembly.layout.sector_size)?;
    let esp_file = tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&esp)
        .await?;
    esp_file.set_len(esp_bytes).await?;
    esp_file.sync_all().await?;
    drop(esp_file);

    let _ = mkfs_vfat
        .run(
            [
                "-F",
                "32",
                "-n",
                "ESP",
                "-i",
                &assembly.layout.fat_volume_id,
                "--invariant",
                path_text(&esp)?,
            ],
            MAX_SFDISK_OUTPUT_BYTES,
        )
        .await?;
    for directory in ["EFI", "loader"] {
        let _ = mcopy
            .run(
                [
                    "-m",
                    "-s",
                    "-i",
                    path_text(&esp)?,
                    path_text(&esp_tree.join(directory))?,
                    "::",
                ],
                MAX_SFDISK_OUTPUT_BYTES,
            )
            .await?;
    }
    require_exact_size(&esp, esp_bytes, "ESP").await?;
    Ok(esp)
}

async fn initialize_gpt_disk(
    assembly: &UnsignedImageAssemblyV1,
    layout: &FinalDiskLayoutV1,
    output: &Path,
    sfdisk: &PinnedTool,
) -> Result<(PathBuf, u64)> {
    let disk = output.join("image.logical.raw");
    let disk_bytes = sectors_to_bytes(layout.disk_sectors, assembly.layout.sector_size)?;
    let table = output.join("partition-table.sfdisk");
    let disk_for_init = disk.clone();
    let table_for_init = table.clone();
    let assembly_for_table = assembly.clone();
    let layout_for_table = layout.clone();
    tokio::task::spawn_blocking(move || -> Result<()> {
        let disk_file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&disk_for_init)?;
        disk_file.set_len(disk_bytes)?;
        disk_file.sync_all()?;
        write_partition_table(&table_for_init, &assembly_for_table, &layout_for_table)
    })
    .await
    .context("joining logical disk initialization worker")??;

    let _ = sfdisk
        .run_with_input(
            ["--no-reread", "--no-tell-kernel", path_text(&disk)?],
            &table,
            MAX_SFDISK_OUTPUT_BYTES,
        )
        .await?;
    Ok((disk, disk_bytes))
}

async fn populate_and_verify_partitions(
    disk: &Path,
    esp: &Path,
    prepared: &PreparedFilesystemsV1,
    layout: &FinalDiskLayoutV1,
) -> Result<()> {
    let disk_for_write = disk.to_path_buf();
    let esp_for_write = esp.to_path_buf();
    let root_for_write = prepared.root_filesystem.clone();
    let verity_for_write = prepared.verity.hash_tree.clone();
    let layout_for_write = layout.clone();
    tokio::task::spawn_blocking(move || -> Result<()> {
        let mut disk_file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&disk_for_write)?;
        write_partition(
            &mut disk_file,
            &esp_for_write,
            layout_for_write.esp_start,
            layout_for_write.esp_sectors,
        )?;
        write_partition(
            &mut disk_file,
            &root_for_write,
            layout_for_write.root_a_start,
            layout_for_write.root_sectors,
        )?;
        write_partition(
            &mut disk_file,
            &verity_for_write,
            layout_for_write.root_a_hash_start,
            layout_for_write.hash_sectors,
        )?;
        disk_file.sync_all()?;
        verify_zero_partition(
            &mut disk_file,
            layout_for_write.root_b_start,
            layout_for_write.root_sectors,
        )?;
        verify_zero_partition(
            &mut disk_file,
            layout_for_write.root_b_hash_start,
            layout_for_write.hash_sectors,
        )
    })
    .await
    .context("joining logical disk partition population worker")?
}

impl FinalDiskLayoutV1 {
    /// Derives checked, aligned geometry from the captured layout contract.
    ///
    /// # Errors
    ///
    /// Returns an error for arithmetic overflow or non-MiB sector geometry.
    pub fn derive(assembly: &UnsignedImageAssemblyV1) -> Result<Self> {
        let sectors_per_mib = (1024_u64 * 1024)
            .checked_div(assembly.layout.sector_size)
            .context("sector size cannot represent a MiB")?;
        if sectors_per_mib == 0 || sectors_per_mib * assembly.layout.sector_size != 1024 * 1024 {
            bail!("sector size does not divide one MiB");
        }
        let esp_sectors = assembly
            .layout
            .esp_size_mib
            .checked_mul(sectors_per_mib)
            .context("ESP sector count overflow")?;
        let root_sectors = assembly
            .layout
            .root_partition_mib
            .checked_mul(sectors_per_mib)
            .context("root sector count overflow")?;
        let hash_sectors = assembly
            .layout
            .verity_partition_mib
            .checked_mul(sectors_per_mib)
            .context("verity sector count overflow")?;
        let root_a_start = align(
            assembly
                .layout
                .esp_start_sector
                .checked_add(esp_sectors)
                .context("root-A start overflow")?,
            assembly.layout.alignment_sectors,
        )?;
        let root_a_hash_start = align(
            root_a_start
                .checked_add(root_sectors)
                .context("root-A hash start overflow")?,
            assembly.layout.alignment_sectors,
        )?;
        let root_b_start = align(
            root_a_hash_start
                .checked_add(hash_sectors)
                .context("root-B start overflow")?,
            assembly.layout.alignment_sectors,
        )?;
        let root_b_hash_start = align(
            root_b_start
                .checked_add(root_sectors)
                .context("root-B hash start overflow")?,
            assembly.layout.alignment_sectors,
        )?;
        let disk_sectors = root_b_hash_start
            .checked_add(hash_sectors)
            .and_then(|value| value.checked_add(assembly.layout.alignment_sectors))
            .context("disk sector count overflow")?;
        Ok(Self {
            disk_sectors,
            esp_start: assembly.layout.esp_start_sector,
            esp_sectors,
            root_a_start,
            root_sectors,
            root_a_hash_start,
            hash_sectors,
            root_b_start,
            root_b_hash_start,
        })
    }
}

struct EspStageInputs {
    version: String,
    fallback_filename: String,
    systemd_boot_filename: String,
    normal_uki_filename: String,
    loader_timeout_seconds: u32,
    bootloader: PathBuf,
    uki_a: PathBuf,
    measurement_a: PathBuf,
    measurement_a_sig: PathBuf,
    recovery_uki_a: PathBuf,
    recovery_uki_b: PathBuf,
}

fn populate_esp_tree(inputs: &EspStageInputs, root: &Path) -> Result<()> {
    for directory in [
        root.join("EFI/BOOT"),
        root.join("EFI/systemd"),
        root.join("EFI/Linux"),
        root.join("EFI/AOS"),
        root.join("loader/entries"),
    ] {
        fs::create_dir_all(directory)?;
    }
    copy_new(
        &inputs.bootloader,
        &root.join("EFI/BOOT").join(&inputs.fallback_filename),
    )?;
    copy_new(
        &inputs.bootloader,
        &root.join("EFI/systemd").join(&inputs.systemd_boot_filename),
    )?;
    let normal = root.join("EFI/Linux").join(&inputs.normal_uki_filename);
    copy_new(&inputs.uki_a, &normal)?;
    copy_new(
        &inputs.measurement_a,
        &normal.with_extension("efi.measurement"),
    )?;
    copy_new(
        &inputs.measurement_a_sig,
        &normal.with_extension("efi.measurement.sig"),
    )?;
    copy_new(&inputs.recovery_uki_a, &root.join("EFI/AOS/recovery-a.efi"))?;
    copy_new(&inputs.recovery_uki_b, &root.join("EFI/AOS/recovery-b.efi"))?;
    write_new(
        &root.join("loader/loader.conf"),
        format!(
            "default aos-*.efi\ntimeout {}\nconsole-mode max\neditor no\n",
            inputs.loader_timeout_seconds
        )
        .as_bytes(),
    )?;
    write_new(
        &root.join("loader/entries/recovery-a.conf"),
        format!(
            "title AOS Recovery A ({})\nefi /EFI/AOS/recovery-a.efi\n",
            inputs.version
        )
        .as_bytes(),
    )?;
    write_new(
        &root.join("loader/entries/recovery-b.conf"),
        format!(
            "title AOS Recovery B ({})\nefi /EFI/AOS/recovery-b.efi\n",
            inputs.version
        )
        .as_bytes(),
    )?;
    Ok(())
}

fn write_partition_table(
    path: &Path,
    assembly: &UnsignedImageAssemblyV1,
    layout: &FinalDiskLayoutV1,
) -> Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    writeln!(file, "label: gpt")?;
    writeln!(file, "label-id: {}", assembly.layout.disk_guid)?;
    for (start, size, type_guid, uuid, name) in expected_partitions(assembly, layout) {
        writeln!(
            file,
            "start={start}, size={size}, type={type_guid}, uuid={uuid}, name=\"{name}\""
        )?;
    }
    file.sync_all()?;
    Ok(())
}

fn expected_partitions<'a>(
    assembly: &'a UnsignedImageAssemblyV1,
    layout: &FinalDiskLayoutV1,
) -> [(u64, u64, &'a str, &'a str, &'static str); 5] {
    [
        (
            layout.esp_start,
            layout.esp_sectors,
            &assembly.layout.partition_type_guids.esp,
            &assembly.layout.partition_guids.esp,
            "ESP",
        ),
        (
            layout.root_a_start,
            layout.root_sectors,
            &assembly.layout.partition_type_guids.root,
            &assembly.layout.partition_guids.root_a,
            "root-a",
        ),
        (
            layout.root_a_hash_start,
            layout.hash_sectors,
            &assembly.layout.partition_type_guids.verity,
            &assembly.layout.partition_guids.root_a_hash,
            "root-a-hash",
        ),
        (
            layout.root_b_start,
            layout.root_sectors,
            &assembly.layout.partition_type_guids.root,
            &assembly.layout.partition_guids.root_b,
            "root-b",
        ),
        (
            layout.root_b_hash_start,
            layout.hash_sectors,
            &assembly.layout.partition_type_guids.verity,
            &assembly.layout.partition_guids.root_b_hash,
            "root-b-hash",
        ),
    ]
}

async fn verify_partition_table(
    sfdisk: &PinnedTool,
    disk: &Path,
    assembly: &UnsignedImageAssemblyV1,
    layout: &FinalDiskLayoutV1,
) -> Result<()> {
    let output = sfdisk
        .run(["--json", path_text(disk)?], MAX_SFDISK_OUTPUT_BYTES)
        .await?;
    let document: SfdiskDocument =
        serde_json::from_slice(&output.stdout).context("parsing sfdisk JSON")?;
    let table = document.partitiontable;
    if table.label != "gpt"
        || table.unit != "sectors"
        || !table.id.eq_ignore_ascii_case(&assembly.layout.disk_guid)
    {
        bail!("observed GPT header differs from the captured disk identity");
    }
    let expected = expected_partitions(assembly, layout);
    if table.partitions.len() != expected.len() {
        bail!("observed GPT has the wrong partition count");
    }
    for (actual, (start, size, type_guid, uuid, name)) in table.partitions.iter().zip(expected) {
        if actual.start != start
            || actual.size != size
            || !actual.type_guid.eq_ignore_ascii_case(type_guid)
            || !actual.uuid.eq_ignore_ascii_case(uuid)
            || actual.name != name
        {
            bail!("observed GPT partition differs from the captured layout");
        }
    }
    Ok(())
}

fn write_partition(
    disk: &mut fs::File,
    source: &Path,
    start_sector: u64,
    partition_sectors: u64,
) -> Result<()> {
    let offset = sectors_to_bytes(start_sector, 512)?;
    let capacity = sectors_to_bytes(partition_sectors, 512)?;
    let mut source = fs::File::open(source)?;
    let size = source.metadata()?.len();
    if size == 0 || size > capacity {
        bail!("partition payload is empty or exceeds its fixed capacity");
    }
    disk.seek(SeekFrom::Start(offset))?;
    let copied = std::io::copy(&mut source, disk)?;
    if copied != size {
        bail!("partition payload copy was incomplete");
    }
    Ok(())
}

fn verify_zero_partition(
    disk: &mut fs::File,
    start_sector: u64,
    partition_sectors: u64,
) -> Result<()> {
    disk.seek(SeekFrom::Start(sectors_to_bytes(start_sector, 512)?))?;
    let mut remaining = sectors_to_bytes(partition_sectors, 512)?;
    let mut buffer = [0_u8; 64 * 1024];
    while remaining != 0 {
        let wanted = usize::try_from(remaining.min(buffer.len() as u64))?;
        disk.read_exact(&mut buffer[..wanted])?;
        if buffer[..wanted].iter().any(|byte| *byte != 0) {
            bail!("inactive partition is not zero-filled");
        }
        remaining -= u64::try_from(wanted)?;
    }
    Ok(())
}

fn align(value: u64, alignment: u64) -> Result<u64> {
    if alignment == 0 {
        bail!("disk alignment cannot be zero");
    }
    let rounded = value
        .checked_add(alignment - 1)
        .context("disk alignment overflow")?;
    Ok(rounded / alignment * alignment)
}

fn sectors_to_bytes(sectors: u64, sector_size: u64) -> Result<u64> {
    sectors
        .checked_mul(sector_size)
        .context("disk byte offset overflow")
}

async fn require_exact_size(path: &Path, expected: u64, label: &str) -> Result<()> {
    let metadata = tokio::fs::symlink_metadata(path).await?;
    if !metadata.is_file() || metadata.len() != expected {
        bail!("{label} does not have its exact declared size");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use aos_release_format::platform::Platform;

    use crate::assembly::{
        EfiFilenamesV1, ImageBudgetsV1, ImageCommandLinesV1, ImageLayoutV1, ImageSignerRolesV1,
        PartitionGuidsV1, PartitionTypeGuidsV1, SbatPolicyV1, UNSIGNED_IMAGE_ASSEMBLY_V1,
    };

    use super::*;

    fn sample_assembly(
        sector_size: u64,
        alignment_sectors: u64,
        esp_start_sector: u64,
        esp_size_mib: u64,
        root_partition_mib: u64,
        verity_partition_mib: u64,
    ) -> UnsignedImageAssemblyV1 {
        UnsignedImageAssemblyV1 {
            schema_version: UNSIGNED_IMAGE_ASSEMBLY_V1.to_owned(),
            release_id: "2026.08".to_owned(),
            version: "2026.08.0".to_owned(),
            platform: Platform::X86_64Linux,
            system_variant: "server".to_owned(),
            kernel_release: "6.12.0".to_owned(),
            recovery_abi: 1,
            sbat_generation: 1,
            sbat: SbatPolicyV1 {
                component: "aos".to_owned(),
                vendor: "Andyl".to_owned(),
                package: "aos".to_owned(),
                url: "https://aos.andyl.org".to_owned(),
            },
            command_lines: ImageCommandLinesV1 {
                slot_a: "root=/dev/mapper/root".to_owned(),
                slot_b: "root=/dev/mapper/root".to_owned(),
                recovery: "aos.recovery=1".to_owned(),
            },
            signer_roles: ImageSignerRolesV1 {
                secure_boot: "sb".to_owned(),
                module: "mod".to_owned(),
                pcr: "pcr".to_owned(),
            },
            layout: ImageLayoutV1 {
                sector_size,
                alignment_sectors,
                esp_start_sector,
                esp_size_mib,
                root_partition_mib,
                verity_partition_mib,
                root_filesystem_type: "erofs".to_owned(),
                root_filesystem_uuid: "00000000-0000-4000-8000-000000000001".to_owned(),
                root_filesystem_label: "aos-root".to_owned(),
                erofs_compression_level: 3,
                verity_uuid: "00000000-0000-4000-8000-000000000002".to_owned(),
                verity_salt: "01".repeat(32),
                esp_extra_free_mib: 16,
                disk_guid: "11111111-1111-4111-8111-111111111111".to_owned(),
                partition_type_guids: PartitionTypeGuidsV1 {
                    esp: "C12A7328-F81F-11D2-BA4B-00A0C93EC93B".to_owned(),
                    root: "4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709".to_owned(),
                    verity: "2C7357ED-EBD2-46D9-AEC1-23D437EC2BF5".to_owned(),
                },
                partition_guids: PartitionGuidsV1 {
                    esp: "22222222-2222-4222-8222-222222222221".to_owned(),
                    root_a: "22222222-2222-4222-8222-222222222222".to_owned(),
                    root_a_hash: "22222222-2222-4222-8222-222222222223".to_owned(),
                    root_b: "22222222-2222-4222-8222-222222222224".to_owned(),
                    root_b_hash: "22222222-2222-4222-8222-222222222225".to_owned(),
                },
                fat_volume_id: "A0512345".to_owned(),
                loader_timeout_seconds: 0,
                efi_filenames: EfiFilenamesV1 {
                    fallback: "BOOTX64.EFI".to_owned(),
                    systemd_boot: "systemd-bootx64.efi".to_owned(),
                    normal_uki: "aos-2026.08.efi".to_owned(),
                },
            },
            budgets: ImageBudgetsV1 {
                root_mib: 640,
                initrd_mib: 132,
                uki_mib: 160,
                download_mib: 768,
                converted_download_mib: None,
                recovery_bundle_mib: None,
            },
            initrd_contract: None,
            files: Vec::new(),
            tools: Vec::new(),
        }
    }

    #[test]
    fn alignment_is_checked() {
        assert_eq!(align(2048, 2048).ok(), Some(2048));
        assert_eq!(align(2049, 2048).ok(), Some(4096));
        assert!(align(2048, 0).is_err());
        assert!(align(u64::MAX, 2048).is_err());
        assert_eq!(sectors_to_bytes(2048, 512).ok(), Some(1024 * 1024));
        assert!(sectors_to_bytes(u64::MAX, 512).is_err());
    }

    #[test]
    fn derive_computes_aligned_non_overlapping_ab_verity_geometry() -> Result<()> {
        // 512B sectors => 2048 sectors/MiB; ESP=256 MiB, root=512 MiB, verity=64 MiB.
        let assembly = sample_assembly(512, 2048, 2048, 256, 512, 64);
        let layout = FinalDiskLayoutV1::derive(&assembly)?;

        assert_eq!(layout.esp_start, 2048);
        assert_eq!(layout.esp_sectors, 256 * 2048);
        assert_eq!(layout.root_a_start, 2048 + 256 * 2048);
        assert_eq!(layout.root_sectors, 512 * 2048);
        assert_eq!(layout.root_a_hash_start, layout.root_a_start + 512 * 2048);
        assert_eq!(layout.hash_sectors, 64 * 2048);
        assert_eq!(layout.root_b_start, layout.root_a_hash_start + 64 * 2048);
        assert_eq!(layout.root_b_hash_start, layout.root_b_start + 512 * 2048);
        assert_eq!(
            layout.disk_sectors,
            layout.root_b_hash_start + 64 * 2048 + 2048
        );

        // Verify unaligned esp_start_sector rounds root_a_start up to alignment_sectors.
        let unaligned = sample_assembly(512, 2048, 2049, 1, 2, 1);
        let rounded = FinalDiskLayoutV1::derive(&unaligned)?;
        assert_eq!(rounded.root_a_start % 2048, 0);
        assert_eq!(rounded.root_a_start, 6144);

        // Reject invalid sector sizes and overflow.
        assert!(FinalDiskLayoutV1::derive(&sample_assembly(0, 2048, 2048, 1, 2, 1)).is_err());
        assert!(FinalDiskLayoutV1::derive(&sample_assembly(500, 2048, 2048, 1, 2, 1)).is_err());
        assert!(FinalDiskLayoutV1::derive(&sample_assembly(512, 0, 2048, 1, 2, 1)).is_err());
        assert!(
            FinalDiskLayoutV1::derive(&sample_assembly(512, 2048, 2048, u64::MAX, 2, 1)).is_err()
        );
        Ok(())
    }

    #[test]
    fn write_partition_and_verify_zero_partition_enforce_bounds() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let disk_path = dir.path().join("disk.raw");
        let mut disk = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&disk_path)?;
        disk.set_len(16 * 512)?;

        let payload = dir.path().join("root-a.img");
        fs::write(&payload, vec![0xAB; 1024])?;
        write_partition(&mut disk, &payload, 2, 4)?;

        // Slot B (sectors 8..12) remains all zeroes.
        verify_zero_partition(&mut disk, 8, 4)?;
        // Slot A (sectors 2..6) is non-zero and must fail zero verification.
        assert!(verify_zero_partition(&mut disk, 2, 4).is_err());

        // Empty or oversized partition payloads are rejected.
        let empty = dir.path().join("empty.img");
        fs::write(&empty, b"")?;
        assert!(write_partition(&mut disk, &empty, 8, 2).is_err());

        let too_large = dir.path().join("too-large.img");
        fs::write(&too_large, vec![0xCD; 5 * 512])?;
        assert!(write_partition(&mut disk, &too_large, 8, 4).is_err());

        // sfdisk partition script includes all five canonical partitions.
        let assembly = sample_assembly(512, 2048, 2048, 16, 32, 4);
        let layout = FinalDiskLayoutV1::derive(&assembly)?;
        let table = dir.path().join("table.sfdisk");
        write_partition_table(&table, &assembly, &layout)?;
        let rendered = fs::read_to_string(&table)?;
        assert!(rendered.contains("label: gpt"));
        assert!(rendered.contains("name=\"ESP\""));
        assert!(rendered.contains("name=\"root-a\""));
        assert!(rendered.contains("name=\"root-a-hash\""));
        assert!(rendered.contains("name=\"root-b\""));
        assert!(rendered.contains("name=\"root-b-hash\""));
        Ok(())
    }

    #[test]
    fn populate_esp_tree_writes_configured_loader_timeout() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let stub = dir.path().join("stub.efi");
        fs::write(&stub, b"stub")?;

        for timeout in [0_u32, 3_u32, 10_u32] {
            let root = dir.path().join(format!("esp-{timeout}"));
            fs::create_dir(&root)?;
            let inputs = EspStageInputs {
                version: "2026.08".to_owned(),
                fallback_filename: "BOOTX64.EFI".to_owned(),
                systemd_boot_filename: "systemd-bootx64.efi".to_owned(),
                normal_uki_filename: "aos-2026.08.efi".to_owned(),
                loader_timeout_seconds: timeout,
                bootloader: stub.clone(),
                uki_a: stub.clone(),
                measurement_a: stub.clone(),
                measurement_a_sig: stub.clone(),
                recovery_uki_a: stub.clone(),
                recovery_uki_b: stub.clone(),
            };
            populate_esp_tree(&inputs, &root)?;
            let loader_conf = fs::read_to_string(root.join("loader/loader.conf"))?;
            assert_eq!(
                loader_conf,
                format!("default aos-*.efi\ntimeout {timeout}\nconsole-mode max\neditor no\n")
            );
        }

        // Omitting `loader_timeout_seconds` from older assembly JSON defaults to 3.
        let assembly = sample_assembly(512, 2048, 2048, 16, 32, 4);
        let mut value = serde_json::to_value(&assembly)?;
        value["layout"]
            .as_object_mut()
            .context("layout object")?
            .remove("loader_timeout_seconds");
        let decoded: UnsignedImageAssemblyV1 = serde_json::from_value(value)?;
        assert_eq!(decoded.layout.loader_timeout_seconds, 3);
        Ok(())
    }
}
