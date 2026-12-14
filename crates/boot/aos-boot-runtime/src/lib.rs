//! Retained boot operations for AOS image activation and initrd recovery.
//!
//! The `commands` module exposes installed entry points with `boot-tools` enabled.
//! Image staging, measurement evidence, paired recovery payloads, firmware
//! selection, and journal-owned store transport share one implementation here.
//! [`preparation`] executes authenticated transaction-scoped preparation artifacts.
//!
//! Systemd service and credential operations belong to `aos-activation-systemd`.
//! Executable names and durable boot formats remain independent of Cargo names.

#![forbid(unsafe_code)]

#[cfg(feature = "boot-tools")]
pub mod commands;
pub mod preparation;

#[cfg(feature = "boot-tools")]
mod boot_platform;
#[cfg(feature = "boot-tools")]
mod boot_storage;
#[cfg(feature = "boot-tools")]
mod image_profile;
#[cfg(feature = "boot-tools")]
mod image_stage;
#[cfg(feature = "boot-tools")]
mod initrd_archive;
#[cfg(feature = "boot-tools")]
mod initrd_store;
#[cfg(feature = "boot-tools")]
mod measurement_index;
mod process;
#[cfg(feature = "boot-tools")]
mod recovery;
#[cfg(feature = "boot-tools")]
mod store_closure;

#[cfg(feature = "boot-tools")]
pub(crate) const MAX_CMDLINE_BYTES: usize = 64 * 1024;
#[cfg(feature = "boot-tools")]
pub(crate) const MAX_SYSFS_ATTR_BYTES: usize = 4096;

#[cfg(feature = "boot-tools")]
pub(crate) fn read_bounded(
    path: &std::path::Path,
    limit: u64,
    label: &str,
) -> anyhow::Result<Vec<u8>> {
    let max_bytes = usize::try_from(limit).unwrap_or(usize::MAX);
    aos_fs::read_regular(path, aos_fs::RegularReadOptions::nofollow(max_bytes)).map_err(|error| {
        match error {
            aos_fs::FsError::NotRegularFile => {
                anyhow::anyhow!("{label} is not a bounded regular file")
            }
            aos_fs::FsError::ExceedsLimit { .. } => {
                anyhow::anyhow!("{label} exceeds its boundary")
            }
            other => anyhow::Error::new(other),
        }
    })
}

#[cfg(feature = "boot-tools")]
pub(crate) fn read_bounded_proc_or_sys_text(
    path: &std::path::Path,
    max_bytes: usize,
) -> anyhow::Result<String> {
    use anyhow::Context as _;

    let mut file =
        std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let bytes = aos_fs::read_bounded(&mut file, max_bytes)
        .with_context(|| format!("reading {}", path.display()))?;
    String::from_utf8(bytes).with_context(|| format!("decoding {}", path.display()))
}
