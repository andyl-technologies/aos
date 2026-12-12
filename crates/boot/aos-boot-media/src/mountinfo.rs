//! Dependency-free parser for Linux `/proc/self/mountinfo` entries.
//!
//! Each line of `/proc/self/mountinfo` follows the kernel `proc(5)` layout:
//!
//! ```text
//! 36 35 98:0 /mnt1 /mnt2 rw,noatime master:1 - ext3 /dev/root rw,errors=continue
//! ```
//!
//! Fields before the `-` separator carry the mount ID, parent ID, major:minor
//! device number, mount root, mount point, per-mount options, and zero or more
//! optional tags. Fields after `-` carry the filesystem type, mount source, and
//! superblock options. Octal escape sequences (`\040`, `\011`, `\012`, `\134`)
//! emitted by Linux `mangle_path` / `seq_show_option` are decoded cleanly.

use std::io;
use std::path::Path;

const PROC_MOUNTINFO: &str = "/proc/self/mountinfo";
const MAX_MOUNTINFO_BYTES: u64 = 4 * 1024 * 1024;

/// One parsed mount table entry from `/proc/self/mountinfo`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MountEntry {
    /// Kernel mount identifier (`stx_mnt_id` / field 1).
    pub mount_id: u64,
    /// Block device `major:minor` identifier (field 3).
    pub dev_major_minor: String,
    /// Unescaped mount point path relative to the process root (field 5).
    pub mount_point: String,
    /// Comma-separated per-mount options such as `ro,nodev,nosuid` (field 6).
    pub options: String,
    /// Filesystem type name after the `-` separator (e.g. `vfat`, `ext4`, `overlay`).
    pub fs_type: String,
    /// Unescaped mount source device or filesystem label after `fs_type`.
    pub source: String,
    /// Comma-separated superblock options after `source`.
    pub super_options: String,
}

impl MountEntry {
    /// Reports whether the per-mount options contain an exact comma-separated `option`.
    #[must_use]
    pub fn has_option(&self, option: &str) -> bool {
        self.options.split(',').any(|entry| entry == option)
    }

    /// Reports whether the superblock options contain an exact comma-separated `option`.
    #[must_use]
    pub fn has_super_option(&self, option: &str) -> bool {
        self.super_options.split(',').any(|entry| entry == option)
    }

    /// Returns the value of a `key=value` entry in the superblock options, if present.
    #[must_use]
    pub fn super_option_value(&self, key: &str) -> Option<&str> {
        let prefix = format!("{key}=");
        self.super_options
            .split(',')
            .find_map(|entry| entry.strip_prefix(&prefix))
    }
}

/// Decodes Linux procfs octal escape sequences (`\NNN`) in a mountinfo token.
///
/// Linux escapes space (`\040`), tab (`\011`), newline (`\012`), and backslash
/// (`\134`) in mountinfo path and option fields. Any backslash that does not
/// introduce three valid octal digits representing a byte (`0..=255`) is
/// preserved literally.
#[must_use]
pub fn unescape_octal(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;

    while index < bytes.len() {
        if bytes[index] == b'\\'
            && index + 3 < bytes.len()
            && let Some(value) =
                decode_octal_triplet(bytes[index + 1], bytes[index + 2], bytes[index + 3])
        {
            decoded.push(value);
            index += 4;
            continue;
        }
        decoded.push(bytes[index]);
        index += 1;
    }

    String::from_utf8(decoded)
        .unwrap_or_else(|error| String::from_utf8_lossy(error.as_bytes()).into_owned())
}

fn decode_octal_triplet(d0: u8, d1: u8, d2: u8) -> Option<u8> {
    if !(b'0'..=b'3').contains(&d0) || !(b'0'..=b'7').contains(&d1) || !(b'0'..=b'7').contains(&d2)
    {
        return None;
    }
    let value = u16::from(d0 - b'0') * 64 + u16::from(d1 - b'0') * 8 + u16::from(d2 - b'0');
    u8::try_from(value).ok()
}

/// Parses one `/proc/self/mountinfo` line, returning `None` if malformed.
#[must_use]
pub fn parse_line(line: &str) -> Option<MountEntry> {
    let fields: Vec<&str> = line.split_ascii_whitespace().collect();
    let separator = fields.iter().position(|field| *field == "-")?;
    if separator < 6 || fields.len() < separator + 3 {
        return None;
    }

    let mount_id = fields[0].parse::<u64>().ok()?;
    let dev_major_minor = fields[2].to_owned();
    let mount_point = unescape_octal(fields[4]);
    let options = unescape_octal(fields[5]);
    let fs_type = unescape_octal(fields[separator + 1]);
    let source = unescape_octal(fields[separator + 2]);
    let super_options = fields
        .get(separator + 3)
        .map(|raw| unescape_octal(raw))
        .unwrap_or_default();

    Some(MountEntry {
        mount_id,
        dev_major_minor,
        mount_point,
        options,
        fs_type,
        source,
        super_options,
    })
}

/// Parses all valid entries from `/proc/self/mountinfo` text.
#[must_use]
pub fn parse(content: &str) -> Vec<MountEntry> {
    content.lines().filter_map(parse_line).collect()
}

/// Reads and parses the current process's `/proc/self/mountinfo`.
///
/// # Errors
///
/// Returns any I/O error raised while reading `/proc/self/mountinfo`.
pub fn read_current() -> io::Result<Vec<MountEntry>> {
    let bytes = crate::read_bounded_file(Path::new(PROC_MOUNTINFO), MAX_MOUNTINFO_BYTES)?;
    let content = String::from_utf8(bytes)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    Ok(parse(&content))
}

/// Returns all entries whose unescaped mount point equals `mount_point`.
#[must_use]
pub fn find_by_mount_point<'a>(
    entries: &'a [MountEntry],
    mount_point: &str,
) -> Vec<&'a MountEntry> {
    entries
        .iter()
        .filter(|entry| entry.mount_point == mount_point)
        .collect()
}

/// Reports whether any mount entry references `dev_major_minor` (e.g. `"8:1"`).
#[must_use]
pub fn is_device_mounted(entries: &[MountEntry], dev_major_minor: &str) -> bool {
    entries
        .iter()
        .any(|entry| entry.dev_major_minor == dev_major_minor)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_standard_and_optional_tag_lines() {
        let content = concat!(
            "22 1 0:20 / /proc rw,nosuid,nodev,noexec,relatime shared:12 - proc proc rw\n",
            "36 35 259:1 / /boot ro,nodev,nosuid,noexec shared:1 master:2 - vfat /dev/nvme0n1p1 rw,fmask=0022\n",
            "42 1 0:45 / /etc rw,relatime - overlay overlay rw,lowerdir+=/run/etc/lower,upperdir=/run/etc/upper/dir\n",
            "malformed line without separator\n",
            "1 2 3 4 - only_two\n",
        );

        let entries = parse(content);
        assert_eq!(entries.len(), 3);

        assert_eq!(entries[0].mount_id, 22);
        assert_eq!(entries[0].dev_major_minor, "0:20");
        assert_eq!(entries[0].mount_point, "/proc");
        assert_eq!(entries[0].fs_type, "proc");
        assert_eq!(entries[0].source, "proc");
        assert!(entries[0].has_option("rw"));
        assert!(!entries[0].has_option("ro"));

        assert_eq!(entries[1].mount_id, 36);
        assert_eq!(entries[1].dev_major_minor, "259:1");
        assert_eq!(entries[1].mount_point, "/boot");
        assert!(entries[1].has_option("ro"));
        assert_eq!(entries[1].fs_type, "vfat");
        assert_eq!(entries[1].source, "/dev/nvme0n1p1");
        assert_eq!(entries[1].super_option_value("fmask"), Some("0022"));

        assert_eq!(entries[2].mount_id, 42);
        assert_eq!(
            entries[2].super_option_value("upperdir"),
            Some("/run/etc/upper/dir")
        );
        assert!(entries[2].has_super_option("lowerdir+=/run/etc/lower"));
    }

    #[test]
    fn unescapes_octal_sequences_and_preserves_invalid_escapes() {
        assert_eq!(unescape_octal(r"/mnt/my\040disk"), "/mnt/my disk");
        assert_eq!(unescape_octal(r"a\011b\012c\134d"), "a\tb\nc\\d");
        assert_eq!(unescape_octal(r"/mnt/plain"), "/mnt/plain");
        assert_eq!(unescape_octal(r"/mnt/\999\04"), r"/mnt/\999\04");
        assert_eq!(unescape_octal(r"trailing\"), r"trailing\");
    }

    #[test]
    fn lookup_helpers_match_mount_points_and_devices() {
        let content = concat!(
            "10 1 8:1 / /boot ro,nosuid - vfat /dev/sda1 ro\n",
            "11 10 8:2 / /mnt/with\\040space rw - ext4 /dev/sda2 rw\n",
            "12 1 8:1 / /boot ro,nosuid - vfat /dev/sda1 ro\n",
        );
        let entries = parse(content);

        assert_eq!(find_by_mount_point(&entries, "/boot").len(), 2);
        assert_eq!(find_by_mount_point(&entries, "/mnt/with space").len(), 1);
        assert!(find_by_mount_point(&entries, "/absent").is_empty());

        assert!(is_device_mounted(&entries, "8:1"));
        assert!(is_device_mounted(&entries, "8:2"));
        assert!(!is_device_mounted(&entries, "8:3"));
    }
}
