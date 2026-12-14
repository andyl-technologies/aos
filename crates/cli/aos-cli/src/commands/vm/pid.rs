//! PID file tracking with Linux `/proc/<pid>/stat` start-time verification.
//!
//! Records both process ID and process start time so stop/rm commands cannot
//! accidentally signal or refuse action because of a recycled PID.

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use super::set_private_file_permissions;

/// Maximum VM PID file size read into memory.
const MAX_PID_FILE_BYTES: usize = 256;

/// Maximum `/proc/<pid>/stat` payload size read into memory.
#[cfg(target_os = "linux")]
const MAX_PROC_STAT_BYTES: usize = 8 * 1024;

/// Removes the VM PID file when QEMU exits or fails.
pub(super) struct PidFileGuard {
    path: PathBuf,
}

impl Drop for PidFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct PidRecord {
    pub(super) pid: u32,
    pub(super) start_time: Option<u64>,
}

/// Parses field 22 (`starttime`) from Linux `/proc/<pid>/stat` contents.
///
/// Field 2 is `(comm)`, which may contain spaces and parentheses, so parsing
/// locates the last `)` and indexes field 22 relative to field 3 (`state`).
pub(super) fn parse_proc_stat_start_time(stat: &str) -> Option<u64> {
    let rparen = stat.rfind(')')?;
    let after_comm = stat.get(rparen + 1..)?;
    after_comm.split_whitespace().nth(19)?.parse::<u64>().ok()
}

pub(super) fn read_process_start_time(pid: u32) -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let file = fs::File::open(format!("/proc/{pid}/stat")).ok()?;
        let bytes = aos_core::io::read_bounded(file, MAX_PROC_STAT_BYTES).ok()?;
        let stat = String::from_utf8(bytes).ok()?;
        parse_proc_stat_start_time(&stat)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        None
    }
}

fn parse_pid_record(contents: &str) -> Option<PidRecord> {
    let mut parts = contents.split_whitespace();
    let pid: u32 = parts.next()?.parse().ok()?;
    if pid == 0 {
        return None;
    }
    let start_time = match parts.next() {
        Some(raw) => Some(raw.parse::<u64>().ok()?),
        None => None,
    };
    Some(PidRecord { pid, start_time })
}

pub(super) fn pid_record_matches_live(record: &PidRecord) -> bool {
    #[cfg(unix)]
    {
        let Ok(raw) = i32::try_from(record.pid) else {
            return false;
        };
        let Some(target) = rustix::process::Pid::from_raw(raw) else {
            return false;
        };
        if rustix::process::test_kill_process(target).is_err() {
            return false;
        }
    }
    if let Some(expected_start) = record.start_time {
        #[cfg(target_os = "linux")]
        {
            return read_process_start_time(record.pid) == Some(expected_start);
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = expected_start;
        }
    }
    true
}

pub(super) fn read_live_pid_record(pid_path: &Path) -> Option<PidRecord> {
    let contents = aos_fs::read_regular_to_string(
        pid_path,
        aos_fs::RegularReadOptions::nofollow(MAX_PID_FILE_BYTES),
    )
    .ok()?;
    let record = parse_pid_record(&contents)?;
    pid_record_matches_live(&record).then_some(record)
}

pub(super) fn read_live_pid(pid_path: &Path) -> Option<u32> {
    read_live_pid_record(pid_path).map(|record| record.pid)
}

pub(super) fn write_pid_file(pid_path: &Path, pid: u32) -> Result<PidFileGuard> {
    let payload = match read_process_start_time(pid) {
        Some(start_time) => format!("{pid} {start_time}\n"),
        None => format!("{pid}\n"),
    };

    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }

    let mut file = options
        .open(pid_path)
        .with_context(|| format!("opening VM PID file {}", pid_path.display()))?;
    file.write_all(payload.as_bytes())
        .with_context(|| format!("writing VM PID file {}", pid_path.display()))?;
    set_private_file_permissions(pid_path)?;
    Ok(PidFileGuard {
        path: pid_path.to_path_buf(),
    })
}
