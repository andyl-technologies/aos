//! Block-device I/O, bounded reads, SHA-256 verification, and JSON/command helpers.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use serde_json::Value;

const STAGING_TOOL_TIMEOUT: Duration = Duration::from_secs(30 * 60);
const STAGING_TOOL_OUTPUT_CAP: usize = 64 * 1024;

pub(super) fn verify_range(
    source: &Path,
    offset: u64,
    size: u64,
    sectors: u64,
    digest: &str,
) -> Result<()> {
    ensure!(
        size > 0
            && size
                <= sectors
                    .checked_mul(512)
                    .context("partition size overflow")?,
        "component exceeds partition extent"
    );
    let mut input = OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(source)?;
    let metadata = input.metadata()?;
    ensure!(
        metadata.is_file(),
        "logical disk is not a regular file: {}",
        source.display()
    );
    ensure!(
        offset
            .checked_add(size)
            .is_some_and(|end| end <= metadata.len()),
        "component is outside logical disk"
    );
    input.seek(SeekFrom::Start(offset))?;
    ensure!(
        digest_reader(&mut input.take(size))? == digest_hex(digest)?,
        "logical disk component digest differs: {}",
        source.display()
    );
    Ok(())
}

pub(super) fn validate_block_capacity(destination: &Path, size: u64) -> Result<()> {
    let mut device = OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(destination)?;
    ensure!(
        device.metadata()?.file_type().is_block_device(),
        "destination is not a block device"
    );
    ensure!(
        device.seek(SeekFrom::End(0))? >= size,
        "destination partition is smaller than candidate"
    );
    Ok(())
}

pub(super) fn write_block_range(
    source: &Path,
    offset: u64,
    destination: &Path,
    size: u64,
    digest: &str,
) -> Result<()> {
    let mut output = OpenOptions::new()
        .write(true)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(destination)?;
    ensure!(
        output.metadata()?.file_type().is_block_device(),
        "destination is not a block device"
    );
    // A regular seek on the already opened device obtains its usable extent.
    ensure!(
        output.seek(SeekFrom::End(0))? >= size,
        "destination partition is smaller than candidate"
    );
    output.seek(SeekFrom::Start(0))?;
    let mut input = File::open(source)?;
    input.seek(SeekFrom::Start(offset))?;
    ensure!(
        io::copy(&mut input.take(size), &mut output)? == size,
        "short inactive slot write"
    );
    output.sync_all()?;
    let readback = File::open(destination)?;
    ensure!(
        digest_reader(&mut readback.take(size))? == digest_hex(digest)?,
        "inactive slot read-back differs"
    );
    Ok(())
}

pub(super) fn digest_hex(value: &str) -> Result<&str> {
    let hex = value.strip_prefix("sha256:").unwrap_or(value);
    ensure!(
        aos_boot_media::digest::is_canonical(hex),
        "artifact SHA-256 identity is malformed"
    );
    Ok(hex)
}

pub(super) fn digest_reader(reader: &mut impl Read) -> Result<String> {
    let (digest, _) = aos_core::io::hash_reader(reader)?;
    Ok(digest.hex())
}

pub(super) fn read_bounded(path: &Path, size: u64) -> Result<Vec<u8>> {
    let max_bytes = usize::try_from(size).unwrap_or(usize::MAX);
    aos_fs::read_regular(path, aos_fs::RegularReadOptions::nofollow(max_bytes)).map_err(|error| {
        match error {
            aos_fs::FsError::NotRegularFile => anyhow::anyhow!("metadata is not a regular file"),
            aos_fs::FsError::ExceedsLimit { .. } => {
                anyhow::anyhow!("metadata exceeds its boundary")
            }
            other => anyhow::Error::new(other),
        }
    })
}

pub(super) fn string<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    value
        .get(key)
        .and_then(Value::as_str)
        .with_context(|| format!("missing string {key}"))
}

pub(super) fn integer(value: &Value, key: &str) -> Result<u64> {
    value
        .get(key)
        .and_then(Value::as_u64)
        .with_context(|| format!("missing integer {key}"))
}

pub(super) fn successful(command: Command) -> Result<()> {
    let limits = aos_proc::CommandLimits::new()
        .timeout(STAGING_TOOL_TIMEOUT)
        .max_stdout_bytes(STAGING_TOOL_OUTPUT_CAP)
        .max_stderr_bytes(STAGING_TOOL_OUTPUT_CAP);
    let output = aos_proc::run_bounded(command, &limits)?;
    ensure!(
        output.status.success(),
        "selected staging tool failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}
