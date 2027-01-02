//! Canonical downloadable disk encodings and exact round-trip verification.

use std::ffi::OsString;
use std::fs;
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use aos_release_format::digest::Sha256Digest;

use crate::input::digest_regular_file;
use crate::io_util::path_text;
use crate::tools::PinnedTool;

const MAX_QEMU_OUTPUT_BYTES: u64 = 1024 * 1024;
const MAX_VMDK_DESCRIPTOR_BYTES: u64 = 1024 * 1024;
const VMDK_SECTOR_BYTES: u64 = 512;
const VHD_FOOTER_BYTES: u64 = 512;
// Pin a fixed worker thread count (never `-T0`) so `zstd` multithreaded
// compression produces bit-for-bit identical output regardless of host cores.
const ZSTD_THREADS_ARG: &str = "-T8";
// Pin preset, integrity check, worker thread count (never `-T0`), and block
// size so `xz` multithreaded framing stays bit-for-bit identical across hosts
// and across `xz` versions. Like `zstd` (`-T8` here vs `-T1` in Nix), the
// external finalizer uses bounded multi-threading while Nix sandbox builds
// (`modules/image/_compress-xz.sh`) stay single-threaded (`-T1`).
const XZ_PRESET_ARG: &str = "-6";
const XZ_THREADS_ARG: &str = "-T4";
const XZ_BLOCK_SIZE_ARG: &str = "--block-size=25165824";
const XZ_CHECK_ARG: &str = "--check=crc64";

/// Download encodings proven to reconstruct one exact logical disk.
#[derive(Debug)]
pub struct DiskFormatsV1 {
    /// Zstandard-compressed raw disk.
    pub raw_zstd: PathBuf,
    /// XZ-compressed raw disk.
    pub raw_xz: PathBuf,
    /// Canonical QCOW2 encoding.
    pub qcow2: PathBuf,
    /// XZ-compressed canonical QCOW2 encoding.
    pub qcow2_xz: PathBuf,
    /// Canonical stream-optimized VMDK encoding.
    pub vmdk: PathBuf,
    /// XZ-compressed canonical stream-optimized VMDK encoding.
    pub vmdk_xz: PathBuf,
    /// Canonical dynamic VHD encoding.
    pub vhd: PathBuf,
    /// XZ-compressed canonical dynamic VHD encoding.
    pub vhd_xz: PathBuf,
    /// Exact logical-disk identity reconstructed by every format.
    pub logical_disk_sha256: Sha256Digest,
}

/// Converts a logical disk and round-trips every downloadable format.
///
/// # Errors
///
/// Returns an error when conversion/checking fails, a compressed or converted
/// encoding exceeds its respective download budget, a format contains an
/// unrecognized nondeterministic field, or any reconstruction differs in
/// length or SHA-256 from `logical_disk`.
#[allow(clippy::too_many_arguments)]
pub async fn build_disk_formats(
    logical_disk: &Path,
    output_directory: &Path,
    scratch: &Path,
    raw_download_budget_bytes: u64,
    converted_download_budget_bytes: u64,
    zstd: &PinnedTool,
    xz: &PinnedTool,
    qemu_img: &PinnedTool,
) -> Result<DiskFormatsV1> {
    tokio::fs::create_dir(output_directory).await?;
    tokio::fs::create_dir(scratch).await?;
    let logical_disk_owned = logical_disk.to_path_buf();
    let (logical_size, logical_digest) =
        tokio::task::spawn_blocking(move || digest_regular_file(&logical_disk_owned))
            .await
            .context("joining logical disk digest task")??;

    let raw_scratch = scratch.join("raw-zstd");
    let raw_xz_scratch = scratch.join("raw-xz");
    let qcow2_scratch = scratch.join("qcow2");
    let vmdk_scratch = scratch.join("vmdk");
    let vhd_scratch = scratch.join("vhd");
    for dir in [
        &raw_scratch,
        &raw_xz_scratch,
        &qcow2_scratch,
        &vmdk_scratch,
        &vhd_scratch,
    ] {
        tokio::fs::create_dir(dir).await?;
    }

    let raw_zstd = output_directory.join("aos.raw.zst");
    let raw_xz = output_directory.join("aos.raw.xz");
    let qcow2 = output_directory.join("aos.qcow2");
    let qcow2_xz = output_directory.join("aos.qcow2.xz");
    let vmdk = output_directory.join("aos.vmdk");
    let vmdk_xz = output_directory.join("aos.vmdk.xz");
    let vhd = output_directory.join("aos.vhd");
    let vhd_xz = output_directory.join("aos.vhd.xz");

    let raw_branch = async {
        let _ = zstd
            .run_to_new_file(
                [
                    "-19",
                    ZSTD_THREADS_ARG,
                    "--long=27",
                    "--no-progress",
                    "-q",
                    "-c",
                    "--",
                    path_text(logical_disk)?,
                ],
                None,
                &raw_zstd,
                raw_download_budget_bytes,
            )
            .await?;
        verify_zstd_round_trip(&raw_zstd, logical_size, logical_digest, &raw_scratch, zstd).await
    };

    let raw_xz_branch = async {
        compress_and_verify_xz(
            logical_disk,
            &raw_xz,
            logical_size,
            logical_digest,
            raw_download_budget_bytes,
            &raw_xz_scratch.join("raw-xz-reconstructed.img"),
            xz,
        )
        .await
    };

    let qcow2_branch = async {
        let round_trip = LogicalDiskExpectation {
            logical_disk,
            expected_size: logical_size,
            expected_digest: logical_digest,
            scratch: &qcow2_scratch,
            qemu_img,
        };
        convert(
            qemu_img,
            logical_disk,
            "qcow2",
            Some("compat=1.1,cluster_size=65536,lazy_refcounts=off"),
            &qcow2,
        )
        .await?;
        require_bounded(&qcow2, converted_download_budget_bytes).await?;
        verify_qemu_round_trip(&qcow2, "qcow2", &round_trip).await?;
        let qcow2_path = qcow2.clone();
        let (qcow2_size, qcow2_digest) =
            tokio::task::spawn_blocking(move || digest_regular_file(&qcow2_path))
                .await
                .context("joining QCOW2 digest task")??;
        compress_and_verify_xz(
            &qcow2,
            &qcow2_xz,
            qcow2_size,
            qcow2_digest,
            converted_download_budget_bytes,
            &qcow2_scratch.join("qcow2-xz-reconstructed.qcow2"),
            xz,
        )
        .await
    };

    let vmdk_branch = async {
        let round_trip = LogicalDiskExpectation {
            logical_disk,
            expected_size: logical_size,
            expected_digest: logical_digest,
            scratch: &vmdk_scratch,
            qemu_img,
        };
        convert(
            qemu_img,
            logical_disk,
            "vmdk",
            Some("subformat=streamOptimized,compat6=on"),
            &vmdk,
        )
        .await?;
        let vmdk_path = vmdk.clone();
        tokio::task::spawn_blocking(move || normalize_vmdk_cid(&vmdk_path, logical_digest))
            .await
            .context("joining VMDK normalization task")??;
        require_bounded(&vmdk, converted_download_budget_bytes).await?;
        verify_qemu_round_trip(&vmdk, "vmdk", &round_trip).await?;
        let vmdk_digest_path = vmdk.clone();
        let (vmdk_size, vmdk_digest) =
            tokio::task::spawn_blocking(move || digest_regular_file(&vmdk_digest_path))
                .await
                .context("joining VMDK digest task")??;
        compress_and_verify_xz(
            &vmdk,
            &vmdk_xz,
            vmdk_size,
            vmdk_digest,
            converted_download_budget_bytes,
            &vmdk_scratch.join("vmdk-xz-reconstructed.vmdk"),
            xz,
        )
        .await
    };

    let vhd_branch = async {
        let round_trip = LogicalDiskExpectation {
            logical_disk,
            expected_size: logical_size,
            expected_digest: logical_digest,
            scratch: &vhd_scratch,
            qemu_img,
        };
        convert(
            qemu_img,
            logical_disk,
            "vpc",
            Some("subformat=dynamic,force_size=on"),
            &vhd,
        )
        .await?;
        let vhd_path = vhd.clone();
        tokio::task::spawn_blocking(move || normalize_vhd_footers(&vhd_path, logical_digest))
            .await
            .context("joining VHD normalization task")??;
        require_bounded(&vhd, converted_download_budget_bytes).await?;
        verify_qemu_round_trip(&vhd, "vpc", &round_trip).await?;
        let vhd_digest_path = vhd.clone();
        let (vhd_size, vhd_digest) =
            tokio::task::spawn_blocking(move || digest_regular_file(&vhd_digest_path))
                .await
                .context("joining VHD digest task")??;
        compress_and_verify_xz(
            &vhd,
            &vhd_xz,
            vhd_size,
            vhd_digest,
            converted_download_budget_bytes,
            &vhd_scratch.join("vhd-xz-reconstructed.vhd"),
            xz,
        )
        .await
    };

    tokio::try_join!(
        raw_branch,
        raw_xz_branch,
        qcow2_branch,
        vmdk_branch,
        vhd_branch
    )?;

    Ok(DiskFormatsV1 {
        raw_zstd,
        raw_xz,
        qcow2,
        qcow2_xz,
        vmdk,
        vmdk_xz,
        vhd,
        vhd_xz,
        logical_disk_sha256: logical_digest,
    })
}

async fn convert(
    qemu_img: &PinnedTool,
    source: &Path,
    format: &str,
    options: Option<&str>,
    output: &Path,
) -> Result<()> {
    if tokio::fs::symlink_metadata(output).await.is_ok() {
        bail!("disk encoding output already exists");
    }
    let mut command = vec![
        OsString::from("convert"),
        OsString::from("-f"),
        OsString::from("raw"),
        OsString::from("-O"),
        OsString::from(format),
    ];
    if let Some(options) = options {
        command.push(OsString::from("-o"));
        command.push(OsString::from(options));
    }
    command.push(source.as_os_str().to_owned());
    command.push(output.as_os_str().to_owned());
    let _ = qemu_img.run(command, MAX_QEMU_OUTPUT_BYTES).await?;
    Ok(())
}

async fn verify_zstd_round_trip(
    encoded: &Path,
    expected_size: u64,
    expected_digest: Sha256Digest,
    scratch: &Path,
    zstd: &PinnedTool,
) -> Result<()> {
    let reconstructed = scratch.join("raw-reconstructed.img");
    let _ = zstd
        .run_to_new_file(
            ["-d", "-q", "-c", "--", path_text(encoded)?],
            None,
            &reconstructed,
            expected_size,
        )
        .await?;
    require_reconstruction(&reconstructed, expected_size, expected_digest).await
}

async fn compress_and_verify_xz(
    source: &Path,
    encoded: &Path,
    expected_size: u64,
    expected_digest: Sha256Digest,
    budget_bytes: u64,
    reconstructed: &Path,
    xz: &PinnedTool,
) -> Result<()> {
    let _ = xz
        .run_to_new_file(
            [
                XZ_PRESET_ARG,
                XZ_THREADS_ARG,
                XZ_BLOCK_SIZE_ARG,
                XZ_CHECK_ARG,
                "-q",
                "-c",
                "--",
                path_text(source)?,
            ],
            None,
            encoded,
            budget_bytes,
        )
        .await?;
    let _ = xz
        .run_to_new_file(
            ["-d", "-q", "-c", "--", path_text(encoded)?],
            None,
            reconstructed,
            expected_size,
        )
        .await?;
    require_reconstruction(reconstructed, expected_size, expected_digest).await
}

/// Reference raw disk identity and scratch tools for QEMU format round-trip checks.
struct LogicalDiskExpectation<'a> {
    logical_disk: &'a Path,
    expected_size: u64,
    expected_digest: Sha256Digest,
    scratch: &'a Path,
    qemu_img: &'a PinnedTool,
}

async fn verify_qemu_round_trip(
    encoded: &Path,
    format: &str,
    expectation: &LogicalDiskExpectation<'_>,
) -> Result<()> {
    let LogicalDiskExpectation {
        logical_disk,
        expected_size,
        expected_digest,
        scratch,
        qemu_img,
    } = *expectation;
    if format == "qcow2" {
        let _ = qemu_img
            .run(
                ["check", "-f", format, path_text(encoded)?],
                MAX_QEMU_OUTPUT_BYTES,
            )
            .await?;
    }
    let _ = qemu_img
        .run(
            [
                "compare",
                "-f",
                "raw",
                "-F",
                format,
                path_text(logical_disk)?,
                path_text(encoded)?,
            ],
            MAX_QEMU_OUTPUT_BYTES,
        )
        .await?;
    let reconstructed = scratch.join(format!("{format}-reconstructed.img"));
    let _ = qemu_img
        .run(
            [
                "convert",
                "-f",
                format,
                "-O",
                "raw",
                path_text(encoded)?,
                path_text(&reconstructed)?,
            ],
            MAX_QEMU_OUTPUT_BYTES,
        )
        .await?;
    require_reconstruction(&reconstructed, expected_size, expected_digest).await
}

fn normalize_vmdk_cid(path: &Path, logical_digest: Sha256Digest) -> Result<()> {
    let mut file = fs::OpenOptions::new().read(true).write(true).open(path)?;
    let mut header = [0_u8; 512];
    file.read_exact(&mut header)?;
    if &header[..4] != b"KDMV" {
        bail!("stream-optimized VMDK has an invalid sparse header");
    }

    let descriptor_offset = u64::from_le_bytes(header[28..36].try_into()?);
    let descriptor_sectors = u64::from_le_bytes(header[36..44].try_into()?);
    let descriptor_start = descriptor_offset
        .checked_mul(VMDK_SECTOR_BYTES)
        .context("VMDK descriptor offset overflow")?;
    let descriptor_length = descriptor_sectors
        .checked_mul(VMDK_SECTOR_BYTES)
        .context("VMDK descriptor length overflow")?;
    let descriptor_end = descriptor_start
        .checked_add(descriptor_length)
        .context("VMDK descriptor end overflow")?;
    if descriptor_offset == 0
        || descriptor_length == 0
        || descriptor_length > MAX_VMDK_DESCRIPTOR_BYTES
        || descriptor_end > file.metadata()?.len()
    {
        bail!("stream-optimized VMDK has an invalid descriptor extent");
    }

    let mut descriptor = vec![0_u8; usize::try_from(descriptor_length)?];
    file.seek(SeekFrom::Start(descriptor_start))?;
    file.read_exact(&mut descriptor)?;
    let text_end = descriptor
        .iter()
        .position(|byte| *byte == 0)
        .context("stream-optimized VMDK descriptor has no padding")?;
    if descriptor[text_end..].iter().any(|byte| *byte != 0) {
        bail!("stream-optimized VMDK descriptor has nonzero padding");
    }

    // parentCID contains the same suffix; only a whole descriptor line names this disk.
    let marker = b"CID=";
    let positions = descriptor[..text_end]
        .windows(marker.len())
        .enumerate()
        .filter(|(offset, window)| {
            *window == marker && (*offset == 0 || descriptor[*offset - 1] == b'\n')
        })
        .map(|(offset, _)| offset)
        .collect::<Vec<_>>();
    if positions.len() != 1 {
        bail!("stream-optimized VMDK lacks one unambiguous CID field");
    }
    let value_start = positions[0] + marker.len();
    let value_end = descriptor[value_start..text_end]
        .iter()
        .position(|byte| matches!(byte, b'\r' | b'\n'))
        .map(|length| value_start + length)
        .context("stream-optimized VMDK CID has no line ending")?;
    let value_length = value_end - value_start;
    if !(1..=8).contains(&value_length)
        || !descriptor[value_start..value_end]
            .iter()
            .all(u8::is_ascii_hexdigit)
        || (descriptor[value_end] == b'\r' && descriptor.get(value_end + 1) != Some(&b'\n'))
    {
        bail!("stream-optimized VMDK has a malformed CID field");
    }

    // qemu-img emits a variable-width hexadecimal CID. Extend only its padded
    // descriptor so identical logical disks receive the same eight-digit CID.
    let growth = 8 - value_length;
    if text_end + growth >= descriptor.len() {
        bail!("stream-optimized VMDK descriptor has no room for a canonical CID");
    }
    descriptor.copy_within(value_end..text_end, value_end + growth);
    descriptor[text_end + growth] = 0;
    descriptor[value_start..value_start + 8].copy_from_slice(&logical_digest.hex().as_bytes()[..8]);

    file.seek(SeekFrom::Start(descriptor_start))?;
    file.write_all(&descriptor)?;
    file.sync_all()?;
    Ok(())
}

fn normalize_vhd_footers(path: &Path, logical_digest: Sha256Digest) -> Result<()> {
    let mut file = fs::OpenOptions::new().read(true).write(true).open(path)?;
    let length = file.metadata()?.len();
    if length < VHD_FOOTER_BYTES * 2 {
        bail!("dynamic VHD is shorter than its redundant footers");
    }
    for offset in [0, length - VHD_FOOTER_BYTES] {
        file.seek(SeekFrom::Start(offset))?;
        let mut footer = [0_u8; 512];
        file.read_exact(&mut footer)?;
        if &footer[..8] != b"conectix" {
            bail!("dynamic VHD lacks its canonical footer cookie");
        }
        footer[24..28].fill(0);
        footer[68..84].copy_from_slice(&logical_digest.as_bytes()[..16]);
        footer[84] = 0;
        footer[74] = (footer[74] & 0x0f) | 0x40;
        footer[76] = (footer[76] & 0x3f) | 0x80;
        footer[64..68].fill(0);
        let checksum = !footer
            .iter()
            .fold(0_u32, |sum, byte| sum.wrapping_add(u32::from(*byte)));
        footer[64..68].copy_from_slice(&checksum.to_be_bytes());
        file.seek(SeekFrom::Start(offset))?;
        file.write_all(&footer)?;
    }
    file.sync_all()?;
    Ok(())
}

async fn require_reconstruction(
    path: &Path,
    expected_size: u64,
    expected_digest: Sha256Digest,
) -> Result<()> {
    let owned = path.to_path_buf();
    let (size, digest) = tokio::task::spawn_blocking(move || digest_regular_file(&owned))
        .await
        .context("joining reconstruction digest task")??;
    if size != expected_size || digest != expected_digest {
        bail!("disk encoding does not reconstruct the canonical logical disk");
    }
    Ok(())
}

async fn require_bounded(path: &Path, maximum: u64) -> Result<u64> {
    let metadata = tokio::fs::symlink_metadata(path).await?;
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > maximum {
        bail!("disk encoding is empty, special, or exceeds its download budget");
    }
    Ok(metadata.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vmdk_with_descriptor(text: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0_u8; 1024];
        bytes[..4].copy_from_slice(b"KDMV");
        bytes[28..36].copy_from_slice(&1_u64.to_le_bytes());
        bytes[36..44].copy_from_slice(&1_u64.to_le_bytes());
        bytes[512..512 + text.len()].copy_from_slice(text);
        bytes
    }

    #[test]
    fn normalizes_vmdk_cid_without_changing_parent_cid() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let digest = Sha256Digest::of_bytes("disk");
        let mut results = Vec::new();
        for (index, cid) in ["1234567", "12345678"].iter().enumerate() {
            let path = temporary.path().join(format!("disk-{index}.vmdk"));
            let descriptor =
                format!("# Disk DescriptorFile\nversion=1\nCID={cid}\nparentCID=ffffffff\n");
            fs::write(&path, vmdk_with_descriptor(descriptor.as_bytes()))?;
            normalize_vmdk_cid(&path, digest)?;
            results.push(fs::read(path)?);
        }

        assert_eq!(results[0], results[1]);
        let normalized = &results[0];
        let expected_cid = format!("CID={}\n", &digest.hex()[..8]);
        assert!(
            normalized
                .windows(expected_cid.len())
                .any(|window| window == expected_cid.as_bytes())
        );
        assert!(
            normalized
                .windows(b"parentCID=ffffffff".len())
                .any(|window| window == b"parentCID=ffffffff")
        );
        Ok(())
    }

    #[test]
    fn rejects_duplicate_vmdk_cid_fields() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let path = temporary.path().join("disk.vmdk");
        fs::write(
            &path,
            vmdk_with_descriptor(b"CID=12345678\nCID=87654321\nparentCID=ffffffff\n"),
        )?;

        let result = normalize_vmdk_cid(&path, Sha256Digest::of_bytes("disk"));

        assert!(result.is_err());
        Ok(())
    }

    #[test]
    fn normalizes_redundant_vhd_footer_identity() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let path = temporary.path().join("disk.vhd");
        let mut footer = [0_u8; 512];
        footer[..8].copy_from_slice(b"conectix");
        let mut bytes = footer.to_vec();
        bytes.extend_from_slice(&footer);
        fs::write(&path, bytes)?;
        normalize_vhd_footers(&path, Sha256Digest::of_bytes("disk"))?;
        let normalized = fs::read(path)?;
        assert_eq!(&normalized[..512], &normalized[512..]);
        assert_ne!(&normalized[64..80], &[0_u8; 16]);
        Ok(())
    }

    #[test]
    fn zstd_fixed_thread_compression_is_bit_for_bit_reproducible() -> Result<()> {
        let Some(zstd_bin) = std::env::var_os("PATH").and_then(|paths| {
            std::env::split_paths(&paths)
                .map(|dir| dir.join("zstd"))
                .find(|candidate| candidate.is_file())
        }) else {
            return Ok(());
        };

        let temporary = tempfile::tempdir()?;
        let payload_path = temporary.path().join("payload.bin");
        // Build a 2 MiB semi-compressible payload large enough to span multiple
        // zstd multithreaded job blocks.
        let mut payload = Vec::with_capacity(2 * 1024 * 1024);
        for index in 0_u32..65_536 {
            let mixed = index.wrapping_mul(2_654_435_761);
            payload.extend_from_slice(&mixed.to_le_bytes());
            payload.extend_from_slice(&[0_u8; 28]);
        }
        fs::write(&payload_path, &payload)?;

        for args in [
            vec![
                "-19",
                ZSTD_THREADS_ARG,
                "--long=27",
                "--no-progress",
                "-q",
                "-c",
                "--",
            ],
            vec!["-19", ZSTD_THREADS_ARG, "-q", "-c", "--"],
        ] {
            let run = || -> Result<Vec<u8>> {
                let output = std::process::Command::new(&zstd_bin)
                    .args(&args)
                    .arg(&payload_path)
                    .output()?;
                anyhow::ensure!(
                    output.status.success(),
                    "zstd failed: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
                Ok(output.stdout)
            };
            let first = run()?;
            let second = run()?;
            assert_eq!(
                first, second,
                "zstd {args:?} must be bit-for-bit reproducible"
            );

            let compressed_path = temporary.path().join("out.zst");
            fs::write(&compressed_path, &first)?;
            let decoded = std::process::Command::new(&zstd_bin)
                .args(["-d", "-q", "-c", "--"])
                .arg(&compressed_path)
                .output()?;
            anyhow::ensure!(decoded.status.success(), "zstd decompression failed");
            assert_eq!(decoded.stdout, payload);
        }
        Ok(())
    }

    #[test]
    fn xz_fixed_thread_compression_is_bit_for_bit_reproducible() -> Result<()> {
        let Some(xz_bin) = std::env::var_os("PATH").and_then(|paths| {
            std::env::split_paths(&paths)
                .map(|dir| dir.join("xz"))
                .find(|candidate| candidate.is_file())
        }) else {
            return Ok(());
        };

        let temporary = tempfile::tempdir()?;
        let payload_path = temporary.path().join("payload.bin");
        let mut payload = Vec::with_capacity(2 * 1024 * 1024);
        for index in 0_u32..65_536 {
            let mixed = index.wrapping_mul(2_654_435_761);
            payload.extend_from_slice(&mixed.to_le_bytes());
            payload.extend_from_slice(&[0_u8; 28]);
        }
        fs::write(&payload_path, &payload)?;

        for (args, min_blocks) in [
            (
                vec![
                    XZ_PRESET_ARG,
                    XZ_THREADS_ARG,
                    XZ_BLOCK_SIZE_ARG,
                    XZ_CHECK_ARG,
                    "-q",
                    "-c",
                    "--",
                ],
                1_u64,
            ),
            (
                vec![
                    XZ_PRESET_ARG,
                    XZ_THREADS_ARG,
                    "--block-size=524288",
                    XZ_CHECK_ARG,
                    "-q",
                    "-c",
                    "--",
                ],
                4_u64,
            ),
            (
                vec![XZ_PRESET_ARG, "-T1", XZ_CHECK_ARG, "-q", "-c", "--"],
                1_u64,
            ),
        ] {
            let run = || -> Result<Vec<u8>> {
                let output = std::process::Command::new(&xz_bin)
                    .args(&args)
                    .arg(&payload_path)
                    .output()?;
                anyhow::ensure!(
                    output.status.success(),
                    "xz failed: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
                Ok(output.stdout)
            };
            let first = run()?;
            let second = run()?;
            assert_eq!(
                first, second,
                "xz {args:?} must be bit-for-bit reproducible"
            );

            let compressed_path = temporary.path().join("out.xz");
            fs::write(&compressed_path, &first)?;

            let listed = std::process::Command::new(&xz_bin)
                .args(["--list", "--robot", "--"])
                .arg(&compressed_path)
                .output()?;
            anyhow::ensure!(
                listed.status.success(),
                "xz --list failed: {}",
                String::from_utf8_lossy(&listed.stderr)
            );
            let list_text = String::from_utf8(listed.stdout)?;
            let blocks = list_text
                .lines()
                .find_map(|line| {
                    let fields: Vec<&str> = line.split('\t').collect();
                    (fields.first() == Some(&"file")).then(|| fields.get(2).copied())?
                })
                .ok_or_else(|| anyhow::anyhow!("missing file summary in xz --list output"))?
                .parse::<u64>()?;
            assert!(
                blocks >= min_blocks,
                "xz {args:?} produced {blocks} blocks, expected at least {min_blocks}"
            );

            let decoded = std::process::Command::new(&xz_bin)
                .args(["-d", "-q", "-c", "--"])
                .arg(&compressed_path)
                .output()?;
            anyhow::ensure!(decoded.status.success(), "xz decompression failed");
            assert_eq!(decoded.stdout, payload);
        }
        Ok(())
    }
}
