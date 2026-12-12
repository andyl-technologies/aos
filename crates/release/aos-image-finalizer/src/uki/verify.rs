//! PE architecture and UKI section verification helpers.
//!
//! Extracts image-owned PE sections independently of host binutils target
//! support, verifies section payloads match authorized inputs (allowing only
//! zero padding), confirms recovery UKIs omit normal PCR sections, and checks
//! DOS/PE headers and machine architecture codes.

use std::fs;
use std::io::{Read as _, Seek as _, SeekFrom};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};

use crate::tools::PinnedTool;

pub(super) async fn verify_uki_sections(
    objcopy: &PinnedTool,
    uki: &Path,
    expected: &[(&str, &PathBuf)],
    scratch: &Path,
) -> Result<()> {
    tokio::fs::create_dir(scratch).await?;
    for (section, source) in expected {
        let extracted = scratch.join(section);
        extract_section(objcopy, uki, section, &extracted).await?;
        let expected = tokio::fs::read(source).await?;
        let actual = tokio::fs::read(&extracted).await?;
        if actual.len() < expected.len()
            || actual[..expected.len()] != expected
            || actual[expected.len()..].iter().any(|byte| *byte != 0)
        {
            bail!("final UKI section .{section} differs from its authorized input");
        }
    }
    Ok(())
}

pub(super) async fn verify_absent_section(
    objcopy: &PinnedTool,
    uki: &Path,
    section: &str,
    scratch: &Path,
) -> Result<()> {
    tokio::fs::create_dir(scratch).await?;
    let extracted = scratch.join(section);
    extract_section(objcopy, uki, section, &extracted).await?;
    if tokio::fs::metadata(&extracted)
        .await
        .is_ok_and(|metadata| metadata.len() != 0)
    {
        bail!("recovery UKI unexpectedly carries .{section}");
    }
    Ok(())
}

pub(super) async fn extract_section(
    _objcopy: &PinnedTool,
    uki: &Path,
    section: &str,
    output: &Path,
) -> Result<()> {
    // Native binutils need not recognize the target architecture's PE format.
    let uki = uki.to_path_buf();
    let section = section.to_owned();
    let output = output.to_path_buf();
    tokio::task::spawn_blocking(move || {
        aos_boot_identity::pe::copy_section(&uki, &section, &output)
            .context("extracting image-owned PE section")
    })
    .await
    .context("joining PE section extraction worker")?
}

pub(super) fn verify_pe_machine(path: &Path, expected: &str) -> Result<()> {
    let mut file = fs::File::open(path)?;
    let mut dos = [0_u8; 64];
    file.read_exact(&mut dos)?;
    if &dos[..2] != b"MZ" {
        bail!("signed EFI artifact lacks a DOS header");
    }
    let offset = u64::from(u32::from_le_bytes([dos[60], dos[61], dos[62], dos[63]]));
    file.seek(SeekFrom::Start(offset))?;
    let mut header = [0_u8; 6];
    file.read_exact(&mut header)?;
    if &header[..4] != b"PE\0\0" {
        bail!("signed EFI artifact lacks a PE header");
    }
    let actual = format!("{:04x}", u16::from_le_bytes([header[4], header[5]]));
    if actual != expected {
        bail!("signed EFI artifact has PE machine {actual}, expected {expected}");
    }
    Ok(())
}
