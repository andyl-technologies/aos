//! Width conversions for file metadata whose C types differ by platform.
//!
//! This crate represents permission bits as `u32` and device numbers as `u64`,
//! matching the standard library. Linux already uses those widths, so the
//! conversions are identities there; macOS uses a 16-bit `mode_t` and a signed
//! 32-bit `dev_t`.

use rustix::fs::{Mode, RawMode, Stat};

/// Builds a [`Mode`] from portable permission bits.
///
/// Permission, set-ID, and sticky bits fit in 12 bits, so narrowing on macOS
/// cannot lose any of them.
#[allow(clippy::unnecessary_cast)]
pub(crate) fn mode(bits: u32) -> Mode {
    Mode::from_raw_mode(bits as RawMode)
}

/// Returns the permission, set-ID, and sticky bits of a file.
#[allow(clippy::unnecessary_cast)]
pub(crate) fn permission_bits(stat: &Stat) -> u32 {
    stat.st_mode as u32 & 0o7777
}

/// Returns the device number as [`std::os::unix::fs::MetadataExt::dev`] does.
#[allow(clippy::unnecessary_cast)]
pub(crate) fn device(stat: &Stat) -> u64 {
    stat.st_dev as u64
}
