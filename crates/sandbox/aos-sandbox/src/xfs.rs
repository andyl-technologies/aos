//! XFS project ID inheritance and project block + inode quota helpers.
//!
//! Uses Linux `FS_IOC_FSGETXATTR` / `FS_IOC_FSSETXATTR` to assign an XFS
//! project ID with `FS_XFLAG_PROJINHERIT`, and `quotactl` (`Q_XSETQLIM` /
//! `Q_XGETQUOTA`) for hard block and inode quota enforcement and live usage
//! queries.

use std::ffi::CString;
use std::fs::{self, File};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

const FS_IOC_FSGETXATTR: libc::Ioctl = 0x801c_581f;
const FS_IOC_FSSETXATTR: libc::Ioctl = 0x401c_5820;
const FS_XFLAG_PROJINHERIT: u32 = 0x0000_0200;

const PRJQUOTA: i32 = 2;
const Q_XSETQLIM: i32 = ((b'X' as i32) << 8) + 4;
const Q_XGETQUOTA: i32 = ((b'X' as i32) << 8) + 3;
const FS_DQUOT_VERSION: i8 = 1;
const FS_PROJ_QUOTA: u16 = 1 << 2;
// Linux `<linux/dqblk_xfs.h>` `FS_DQ_*` fieldmask bit positions.
const FS_DQ_ISOFT: i32 = 1 << 0;
const FS_DQ_IHARD: i32 = 1 << 1;
const FS_DQ_BSOFT: i32 = 1 << 2;
const FS_DQ_BHARD: i32 = 1 << 3;

/// Minimum inode quota assigned to any non-zero XFS project disk quota.
pub const MIN_PROJECT_INODE_QUOTA: u64 = 4_096;
/// Average bytes per inode used to derive an XFS project inode limit from `quota_bytes`.
pub const BYTES_PER_PROJECT_INODE: u64 = 16_384;

/// Computes the default XFS project inode quota for a given disk byte budget.
///
/// Returns `0` (unlimited / cleared) when `quota_bytes == 0`, and otherwise
/// `max(4_096, quota_bytes / 16_384)`.
#[must_use]
pub const fn default_inode_quota(quota_bytes: u64) -> u64 {
    if quota_bytes == 0 {
        0
    } else {
        let scaled = quota_bytes / BYTES_PER_PROJECT_INODE;
        if scaled < MIN_PROJECT_INODE_QUOTA {
            MIN_PROJECT_INODE_QUOTA
        } else {
            scaled
        }
    }
}

#[repr(C)]
#[derive(Default)]
struct Fsxattr {
    fsx_xflags: u32,
    fsx_extsize: u32,
    fsx_nextents: u32,
    fsx_projid: u32,
    fsx_cowextsize: u32,
    fsx_pad: [u8; 8],
}

#[repr(C)]
#[derive(Default)]
struct FsDiskQuota {
    d_version: i8,
    d_flags: i8,
    d_fieldmask: u16,
    d_id: u32,
    d_blk_hardlimit: u64,
    d_blk_softlimit: u64,
    d_ino_hardlimit: u64,
    d_ino_softlimit: u64,
    d_bcount: u64,
    d_icount: u64,
    d_itimer: i32,
    d_btimer: i32,
    d_iwarns: u16,
    d_bwarns: u16,
    d_padding2: i32,
    d_rtb_hardlimit: u64,
    d_rtb_softlimit: u64,
    d_rtbcount: u64,
    d_rtbtimer: i32,
    d_rtbwarns: u16,
    d_padding3: i16,
    d_padding4: [i8; 8],
}

fn qcmd(cmd: i32, kind: i32) -> i32 {
    (cmd << 8) | (kind & 0xff)
}

/// Resolves the backing block device for the mount containing `path` from `/proc/self/mountinfo`.
///
/// # Errors
/// Returns an I/O error if `/proc/self/mountinfo` cannot be read or no mount matches.
pub fn backing_device(path: &Path) -> io::Result<(String, String)> {
    let canonical = fs::canonicalize(path)?;
    let target = canonical.to_string_lossy();
    let mountinfo = fs::read_to_string("/proc/self/mountinfo")?;

    let mut best: Option<(usize, String, String)> = None;
    for line in mountinfo.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let left_parts: Vec<&str> = left.split(' ').collect();
        let right_parts: Vec<&str> = right.split(' ').collect();
        if left_parts.len() < 5 || right_parts.len() < 2 {
            continue;
        }
        let mount_point = left_parts[4];
        let fstype = right_parts[0];
        let source = right_parts[1];

        let matches = mount_point == "/"
            || target.as_ref() == mount_point
            || target.starts_with(&format!("{mount_point}/"));
        if matches {
            let score = mount_point.len();
            if best
                .as_ref()
                .is_none_or(|(best_len, _, _)| score >= *best_len)
            {
                best = Some((score, fstype.to_string(), source.to_string()));
            }
        }
    }

    best.map(|(_, fstype, source)| (fstype, source))
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "mount entry not found"))
}

/// Assigns XFS project ID `projid` with `FS_XFLAG_PROJINHERIT` onto directory `dir`.
///
/// # Errors
/// Returns an I/O error if opening `dir` or issuing the `FS_IOC_FS*XATTR` ioctls fails.
pub fn set_project_inherit(dir: &Path, projid: u32) -> io::Result<()> {
    let file = File::open(dir)?;
    let mut attr = Fsxattr::default();

    // SAFETY: `attr` matches Linux `struct fsxattr` for `FS_IOC_FSGETXATTR`.
    if unsafe { libc::ioctl(file.as_raw_fd(), FS_IOC_FSGETXATTR, &raw mut attr) } != 0 {
        return Err(io::Error::last_os_error());
    }
    attr.fsx_projid = projid;
    attr.fsx_xflags |= FS_XFLAG_PROJINHERIT;

    // SAFETY: `attr` matches Linux `struct fsxattr` for `FS_IOC_FSSETXATTR`.
    if unsafe { libc::ioctl(file.as_raw_fd(), FS_IOC_FSSETXATTR, &raw const attr) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn build_project_quota_record(projid: u32, quota_bytes: u64, inode_limit: u64) -> FsDiskQuota {
    let blocks_512 = quota_bytes.div_ceil(512);
    FsDiskQuota {
        d_version: FS_DQUOT_VERSION,
        d_flags: FS_PROJ_QUOTA as i8,
        d_fieldmask: (FS_DQ_ISOFT | FS_DQ_IHARD | FS_DQ_BSOFT | FS_DQ_BHARD) as u16,
        d_id: projid,
        d_blk_hardlimit: blocks_512,
        d_blk_softlimit: blocks_512,
        d_ino_hardlimit: inode_limit,
        d_ino_softlimit: inode_limit,
        ..FsDiskQuota::default()
    }
}

/// Sets (or clears when `quota_bytes == 0`) the XFS project hard/soft block and
/// inode limits for `projid`, using [`default_inode_quota`] for the inode limit.
///
/// # Errors
/// Returns an I/O error if the mount is not XFS with project quotas enabled or `quotactl` fails.
pub fn set_project_quota(pool_path: &Path, projid: u32, quota_bytes: u64) -> io::Result<()> {
    set_project_quota_with_inodes(
        pool_path,
        projid,
        quota_bytes,
        default_inode_quota(quota_bytes),
    )
}

/// Sets (or clears when `quota_bytes == 0` and `inode_limit == 0`) the XFS
/// project hard/soft block and inode limits for `projid`.
///
/// # Errors
/// Returns an I/O error if the mount is not XFS with project quotas enabled or `quotactl` fails.
pub fn set_project_quota_with_inodes(
    pool_path: &Path,
    projid: u32,
    quota_bytes: u64,
    inode_limit: u64,
) -> io::Result<()> {
    let (fstype, source) = backing_device(pool_path)?;
    if fstype != "xfs" {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!(
                "sandbox pool {} is `{fstype}`, expected `xfs`",
                pool_path.display()
            ),
        ));
    }

    let c_dev = CString::new(Path::new(&source).as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in device path"))?;
    let mut dq = build_project_quota_record(projid, quota_bytes, inode_limit);

    // SAFETY: `dq` matches Linux `struct fs_disk_quota` for `Q_XSETQLIM`.
    let rc = unsafe {
        libc::quotactl(
            qcmd(Q_XSETQLIM, PRJQUOTA),
            c_dev.as_ptr(),
            projid as i32,
            (&raw mut dq).cast(),
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Queries live XFS project block usage in bytes for `projid`.
///
/// # Errors
/// Returns an I/O error if the mount cannot be queried via `Q_XGETQUOTA`.
pub fn get_project_usage(pool_path: &Path, projid: u32) -> io::Result<u64> {
    let (fstype, source) = backing_device(pool_path)?;
    if fstype != "xfs" {
        return Ok(0);
    }

    let c_dev = CString::new(Path::new(&source).as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in device path"))?;
    let mut dq = FsDiskQuota::default();

    // SAFETY: `dq` matches Linux `struct fs_disk_quota` for `Q_XGETQUOTA`.
    let rc = unsafe {
        libc::quotactl(
            qcmd(Q_XGETQUOTA, PRJQUOTA),
            c_dev.as_ptr(),
            projid as i32,
            (&raw mut dq).cast(),
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(dq.d_bcount.saturating_mul(512))
}

#[cfg(test)]
mod tests {
    use super::{
        FS_DQ_BHARD, FS_DQ_BSOFT, FS_DQ_IHARD, FS_DQ_ISOFT, MIN_PROJECT_INODE_QUOTA,
        build_project_quota_record, default_inode_quota,
    };

    #[test]
    fn default_inode_quota_clears_on_zero_and_scales_with_floor() {
        assert_eq!(default_inode_quota(0), 0);
        assert_eq!(default_inode_quota(1024), MIN_PROJECT_INODE_QUOTA);
        assert_eq!(
            default_inode_quota(10 * 1024 * 1024),
            MIN_PROJECT_INODE_QUOTA
        );
        assert_eq!(default_inode_quota(1024 * 1024 * 1024), 65_536);
    }

    #[test]
    fn project_quota_record_sets_block_and_inode_hard_and_soft_limits() {
        let one_gib = 1024 * 1024 * 1024u64;
        let inodes = default_inode_quota(one_gib);
        let dq = build_project_quota_record(42, one_gib, inodes);
        assert_eq!(
            dq.d_fieldmask,
            (FS_DQ_ISOFT | FS_DQ_IHARD | FS_DQ_BSOFT | FS_DQ_BHARD) as u16
        );
        assert_eq!(dq.d_fieldmask, 0x000f);
        assert_eq!(dq.d_id, 42);
        assert_eq!(dq.d_blk_hardlimit, one_gib / 512);
        assert_eq!(dq.d_blk_softlimit, one_gib / 512);
        assert_eq!(dq.d_ino_hardlimit, 65_536);
        assert_eq!(dq.d_ino_softlimit, 65_536);

        let cleared = build_project_quota_record(42, 0, default_inode_quota(0));
        assert_eq!(cleared.d_blk_hardlimit, 0);
        assert_eq!(cleared.d_ino_hardlimit, 0);
        assert_eq!(cleared.d_fieldmask, 0x000f);
    }
}
