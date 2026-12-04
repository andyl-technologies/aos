//! XFS project ID inheritance and project block quota helpers.
//!
//! Uses Linux `FS_IOC_FSGETXATTR` / `FS_IOC_FSSETXATTR` to assign an XFS
//! project ID with `FS_XFLAG_PROJINHERIT`, and `quotactl` (`Q_XSETQLIM` /
//! `Q_XGETQUOTA`) for hard block quota enforcement and live usage queries.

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
const FS_DQ_BHARD: i32 = 1 << 3;
const FS_DQ_BSOFT: i32 = 1 << 4;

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

/// Sets (or clears when `quota_bytes == 0`) the XFS project hard block limit for `projid`.
///
/// # Errors
/// Returns an I/O error if the mount is not XFS with project quotas enabled or `quotactl` fails.
pub fn set_project_quota(pool_path: &Path, projid: u32, quota_bytes: u64) -> io::Result<()> {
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
    let blocks_512 = quota_bytes.div_ceil(512);

    let mut dq = FsDiskQuota {
        d_version: FS_DQUOT_VERSION,
        d_flags: FS_PROJ_QUOTA as i8,
        d_fieldmask: (FS_DQ_BHARD | FS_DQ_BSOFT) as u16,
        d_id: projid,
        d_blk_hardlimit: blocks_512,
        d_blk_softlimit: blocks_512,
        ..FsDiskQuota::default()
    };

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
