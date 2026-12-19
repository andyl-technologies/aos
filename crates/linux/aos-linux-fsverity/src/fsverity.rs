//! Safe Linux fs-verity ioctl wrappers and UAPI definitions.
//!
//! This module wraps three stable Linux VFS / fs-verity ioctls:
//!
//! ```text
//! FS_IOC_ENABLE_VERITY  = _IOW('f', 133, struct fsverity_enable_arg)  (0x40806685)
//! FS_IOC_MEASURE_VERITY = _IOWR('f', 134, struct fsverity_digest)     (0xC0046686)
//! FS_IOC_GETFLAGS       = _IOR('f', 1, long)                          (0x80086601 on 64-bit)
//! ```
//!
//! All structures match `<linux/fsverity.h>` and `<linux/fs.h>`. In particular,
//! `FS_IOC_GETFLAGS` encodes `sizeof(long)` in its historical opcode
//! (`_IOR('f', 1, long)`) while Linux's VFS handler writes a 32-bit `int` to
//! userspace; the wrapper passes a zero-initialized `libc::c_long` buffer so
//! the full opcode-declared width is writable under `qemu-user` and sanitizers
//! without exposing uninitialized upper bytes.

use std::fmt;
use std::io;
use std::os::fd::BorrowedFd;
use std::str::FromStr;

use rustix::fs::{FileType, fstat, fstatfs};
use rustix::ioctl::{Opcode, Setter, Updater, ioctl, opcode};
use thiserror::Error;

const FS_VERITY_FL: u32 = 0x0010_0000;
const FS_VERITY_VERSION: u32 = 1;
const SHA256_DIGEST_SIZE: usize = 32;

// Linux <uapi/linux/magic.h> superblock magic numbers for fs-verity-capable
// local filesystems.
const EXT4_SUPER_MAGIC: u64 = 0x0000_EF53;
const F2FS_SUPER_MAGIC: u64 = 0xF2F5_2010;
const BTRFS_SUPER_MAGIC: u64 = 0x9123_683E;

const FS_IOC_ENABLE_VERITY: Opcode = opcode::write::<FsverityEnableArg>(b'f', 133);
const FS_IOC_MEASURE_VERITY: Opcode = opcode::read_write::<FsverityDigestHeader>(b'f', 134);
const FS_IOC_GETFLAGS: Opcode = opcode::read::<libc::c_long>(b'f', 1);

/// SHA-256 fs-verity measurement digest returned by `FS_IOC_MEASURE_VERITY`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FsVerityDigest([u8; SHA256_DIGEST_SIZE]);

impl FsVerityDigest {
    /// Length in bytes of a SHA-256 fs-verity digest.
    pub const LEN: usize = SHA256_DIGEST_SIZE;

    /// Constructs a digest from its raw 32-byte SHA-256 measurement.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; SHA256_DIGEST_SIZE]) -> Self {
        Self(bytes)
    }

    /// Returns the raw 32-byte digest.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; SHA256_DIGEST_SIZE] {
        &self.0
    }

    /// Encodes the digest as 64 lowercase hexadecimal characters.
    #[must_use]
    pub fn to_hex(&self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(SHA256_DIGEST_SIZE * 2);
        for byte in self.0 {
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
        out
    }
}

impl fmt::Display for FsVerityDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl FromStr for FsVerityDigest {
    type Err = FsVerityError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let raw = s.as_bytes();
        if raw.len() != SHA256_DIGEST_SIZE * 2 {
            return Err(FsVerityError::UnexpectedDigestFormat);
        }

        let mut bytes = [0u8; SHA256_DIGEST_SIZE];
        for (index, slot) in bytes.iter_mut().enumerate() {
            let hi = decode_lower_hex_nibble(raw[index * 2])?;
            let lo = decode_lower_hex_nibble(raw[index * 2 + 1])?;
            *slot = (hi << 4) | lo;
        }
        Ok(Self(bytes))
    }
}

fn decode_lower_hex_nibble(byte: u8) -> Result<u8, FsVerityError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(FsVerityError::UnexpectedDigestFormat),
    }
}

/// Validated parameters for `FS_IOC_ENABLE_VERITY`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FsVerityConfig {
    version: u32,
    hash_algorithm: u32,
    block_size: u32,
    salt_size: u32,
    sig_size: u32,
}

impl FsVerityConfig {
    /// Default Merkle tree block size in bytes (4 KiB).
    pub const DEFAULT_BLOCK_SIZE: u32 = 4096;
    /// Minimum supported Merkle tree block size in bytes (1 KiB).
    pub const MIN_BLOCK_SIZE: u32 = 1024;
    /// Maximum supported Merkle tree block size in bytes (64 KiB).
    pub const MAX_BLOCK_SIZE: u32 = 65536;
    /// Linux UAPI hash algorithm constant for SHA-256 (`FS_VERITY_HASH_ALG_SHA256`).
    pub const FS_VERITY_HASH_ALG_SHA256: u32 = 1;

    /// Creates a validated SHA-256 fs-verity configuration for `block_size`.
    ///
    /// # Errors
    ///
    /// Returns [`FsVerityError::InvalidConfig`] if `block_size` is not a power
    /// of two within `[1024, 65536]`.
    pub fn new(block_size: u32) -> Result<Self, FsVerityError> {
        if !block_size.is_power_of_two()
            || !(Self::MIN_BLOCK_SIZE..=Self::MAX_BLOCK_SIZE).contains(&block_size)
        {
            return Err(FsVerityError::InvalidConfig);
        }

        Ok(Self {
            version: FS_VERITY_VERSION,
            hash_algorithm: Self::FS_VERITY_HASH_ALG_SHA256,
            block_size,
            salt_size: 0,
            sig_size: 0,
        })
    }

    /// Returns the fs-verity descriptor version (always `1`).
    #[must_use]
    pub const fn version(self) -> u32 {
        self.version
    }

    /// Returns the fs-verity hash algorithm identifier (always SHA-256).
    #[must_use]
    pub const fn hash_algorithm(self) -> u32 {
        self.hash_algorithm
    }

    /// Returns the Merkle tree block size in bytes.
    #[must_use]
    pub const fn block_size(self) -> u32 {
        self.block_size
    }

    /// Returns the salt length in bytes (always `0`).
    #[must_use]
    pub const fn salt_size(self) -> u32 {
        self.salt_size
    }

    /// Returns the built-in signature length in bytes (always `0`).
    #[must_use]
    pub const fn sig_size(self) -> u32 {
        self.sig_size
    }

    const fn to_enable_arg(self) -> FsverityEnableArg {
        FsverityEnableArg {
            version: self.version,
            hash_algorithm: self.hash_algorithm,
            block_size: self.block_size,
            salt_size: self.salt_size,
            salt_ptr: 0,
            sig_size: self.sig_size,
            __reserved1: 0,
            sig_ptr: 0,
            __reserved2: [0; 11],
        }
    }
}

impl Default for FsVerityConfig {
    fn default() -> Self {
        Self {
            version: FS_VERITY_VERSION,
            hash_algorithm: Self::FS_VERITY_HASH_ALG_SHA256,
            block_size: Self::DEFAULT_BLOCK_SIZE,
            salt_size: 0,
            sig_size: 0,
        }
    }
}

/// Typed failures produced by fs-verity validation and ioctl operations.
#[derive(Debug, Error)]
pub enum FsVerityError {
    /// Target file descriptor does not refer to a regular file.
    #[error("fs-verity target is not a regular file")]
    NotRegularFile,
    /// Target filesystem is not ext4, f2fs, or btrfs.
    #[error("filesystem does not support fs-verity")]
    UnsupportedFilesystem,
    /// File still has open writable descriptors (`ETXTBSY`).
    #[error("cannot enable fs-verity while writable descriptors remain open")]
    WritersOpen,
    /// Caller lacks write permission to the inode or used a writable descriptor (`EACCES`).
    #[error("permission denied enabling fs-verity on this file")]
    PermissionDenied,
    /// File already has fs-verity enabled (`EEXIST`).
    #[error("fs-verity is already enabled on this file")]
    AlreadyEnabled,
    /// File does not have fs-verity enabled (`ENODATA`).
    #[error("fs-verity is not enabled on this file")]
    NotEnabled,
    /// Enabling fs-verity exceeded the active filesystem or project quota (`EDQUOT`).
    #[error("enabling fs-verity exceeded the filesystem quota")]
    QuotaExceeded,
    /// Kernel or mounted filesystem does not support the requested fs-verity ioctl.
    #[error("kernel or mounted filesystem does not support fs-verity")]
    UnsupportedKernelOrFilesystem,
    /// Caller-supplied fs-verity configuration is invalid.
    #[error("invalid fs-verity configuration")]
    InvalidConfig,
    /// Digest string or kernel measurement used an unexpected algorithm or length.
    #[error("unexpected fs-verity digest format")]
    UnexpectedDigestFormat,
    /// Unclassified operating-system I/O error.
    #[error("fs-verity I/O error: {0}")]
    Io(#[from] io::Error),
}

/// Validates that `fd` resides on a filesystem with Linux fs-verity support
/// (`ext4`, `f2fs`, or `btrfs`).
///
/// # Errors
///
/// Returns [`FsVerityError::UnsupportedFilesystem`] when the filesystem super
/// magic is not ext4, f2fs, or btrfs, or [`FsVerityError::Io`] when `fstatfs`
/// fails.
pub fn validate_verity_filesystem(fd: BorrowedFd<'_>) -> Result<(), FsVerityError> {
    let statfs = fstatfs(fd).map_err(|err| FsVerityError::Io(err.into()))?;
    if !is_supported_verity_filesystem(i64::from(statfs.f_type)) {
        return Err(FsVerityError::UnsupportedFilesystem);
    }
    Ok(())
}

/// Enables fs-verity on the regular file referenced by `fd`.
///
/// The file descriptor must be opened read-only (`O_RDONLY`) with no writable
/// descriptors open anywhere on the same inode; otherwise the kernel rejects
/// the ioctl with `ETXTBSY` mapped to [`FsVerityError::WritersOpen`].
///
/// # Errors
///
/// Returns [`FsVerityError::NotRegularFile`] if `fd` is not a regular file,
/// [`FsVerityError::UnsupportedFilesystem`] if the backing filesystem is not
/// ext4, f2fs, or btrfs, [`FsVerityError::WritersOpen`] on `ETXTBSY`,
/// [`FsVerityError::PermissionDenied`] on `EACCES`,
/// [`FsVerityError::AlreadyEnabled`] on `EEXIST`,
/// [`FsVerityError::QuotaExceeded`] on `EDQUOT`,
/// [`FsVerityError::UnsupportedKernelOrFilesystem`] on `ENOTTY` or
/// `EOPNOTSUPP`, [`FsVerityError::InvalidConfig`] on `EINVAL`, or
/// [`FsVerityError::Io`] for other operating-system errors.
pub fn enable_verity(fd: BorrowedFd<'_>, config: FsVerityConfig) -> Result<(), FsVerityError> {
    require_regular_file(fd)?;
    validate_verity_filesystem(fd)?;

    let arg = config.to_enable_arg();
    let setter = unsafe {
        // SAFETY: FS_IOC_ENABLE_VERITY is _IOW('f', 133, struct fsverity_enable_arg)
        // and FsverityEnableArg matches the exact Linux UAPI layout.
        Setter::<FS_IOC_ENABLE_VERITY, FsverityEnableArg>::new(arg)
    };
    unsafe {
        // SAFETY: `fd` is a live borrowed descriptor and `setter` points to an
        // initialized FsverityEnableArg for the duration of the ioctl.
        ioctl(fd, setter)
    }
    .map_err(|err| map_enable_errno(err.raw_os_error()))
}

/// Measures the kernel SHA-256 fs-verity digest of the regular file referenced
/// by `fd`.
///
/// This function does not restrict the filesystem magic so callers can measure
/// verity-protected files exposed through composefs or overlayfs mounts.
///
/// # Errors
///
/// Returns [`FsVerityError::NotRegularFile`] if `fd` is not a regular file,
/// [`FsVerityError::NotEnabled`] if fs-verity is not enabled (`ENODATA`),
/// [`FsVerityError::UnsupportedKernelOrFilesystem`] on `ENOTTY` or
/// `EOPNOTSUPP`, [`FsVerityError::UnexpectedDigestFormat`] if the kernel
/// returns a non-SHA-256 algorithm or unexpected digest length, or
/// [`FsVerityError::Io`] for other operating-system errors.
pub fn measure_verity(fd: BorrowedFd<'_>) -> Result<FsVerityDigest, FsVerityError> {
    require_regular_file(fd)?;

    let mut buffer = FsveritySha256DigestBuf {
        header: FsverityDigestHeader {
            digest_algorithm: 0,
            digest_size: SHA256_DIGEST_SIZE as u16,
        },
        digest: [0u8; SHA256_DIGEST_SIZE],
    };
    let updater = unsafe {
        // SAFETY: FS_IOC_MEASURE_VERITY is _IOWR('f', 134, struct fsverity_digest)
        // and FsveritySha256DigestBuf lays out the header immediately followed by
        // the flexible `digest[32]` byte buffer described by `digest_size = 32`.
        Updater::<FS_IOC_MEASURE_VERITY, FsveritySha256DigestBuf>::new(&mut buffer)
    };
    unsafe {
        // SAFETY: `fd` is a live borrowed descriptor and `buffer` remains pinned
        // and writable for the full ioctl call.
        ioctl(fd, updater)
    }
    .map_err(|err| map_measure_errno(err.raw_os_error()))?;

    if u32::from(buffer.header.digest_algorithm) != FsVerityConfig::FS_VERITY_HASH_ALG_SHA256
        || usize::from(buffer.header.digest_size) != SHA256_DIGEST_SIZE
    {
        return Err(FsVerityError::UnexpectedDigestFormat);
    }

    Ok(FsVerityDigest(buffer.digest))
}

/// Reports whether the regular file referenced by `fd` has `FS_VERITY_FL` set.
///
/// # Errors
///
/// Returns [`FsVerityError::NotRegularFile`] if `fd` is not a regular file,
/// [`FsVerityError::UnsupportedKernelOrFilesystem`] on `ENOTTY` or
/// `EOPNOTSUPP`, or [`FsVerityError::Io`] for other operating-system errors.
pub fn is_verity_enabled(fd: BorrowedFd<'_>) -> Result<bool, FsVerityError> {
    require_regular_file(fd)?;

    let mut flags: libc::c_long = 0;
    let updater = unsafe {
        // SAFETY: FS_IOC_GETFLAGS is _IOR('f', 1, long). Passing a
        // zero-initialized `libc::c_long` satisfies the full 8-byte opcode size
        // under qemu-user and sanitizers while ensuring upper bytes remain zero
        // when Linux fs/ioctl.c writes only a 32-bit `int`.
        Updater::<FS_IOC_GETFLAGS, libc::c_long>::new(&mut flags)
    };
    unsafe {
        // SAFETY: `fd` is a live borrowed descriptor and `flags` provides valid
        // writable storage of width `sizeof(long)` for `FS_IOC_GETFLAGS`.
        ioctl(fd, updater)
    }
    .map_err(|err| map_getflags_errno(err.raw_os_error()))?;

    Ok((flags as u32) & FS_VERITY_FL != 0)
}

fn require_regular_file(fd: BorrowedFd<'_>) -> Result<(), FsVerityError> {
    let stat = fstat(fd).map_err(|err| FsVerityError::Io(err.into()))?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(FsVerityError::NotRegularFile);
    }
    Ok(())
}

const fn is_supported_verity_filesystem(fs_type: i64) -> bool {
    let magic = fs_type as u64;
    matches!(
        magic,
        EXT4_SUPER_MAGIC | F2FS_SUPER_MAGIC | BTRFS_SUPER_MAGIC
    )
}

fn map_enable_errno(raw: i32) -> FsVerityError {
    match raw {
        libc::ETXTBSY => FsVerityError::WritersOpen,
        // Linux returns `EACCES` when the caller lacks write permission on the
        // inode (distinct from `ETXTBSY`, which reports an open writable fd).
        libc::EACCES => FsVerityError::PermissionDenied,
        libc::EEXIST => FsVerityError::AlreadyEnabled,
        libc::EDQUOT => FsVerityError::QuotaExceeded,
        libc::ENOTTY | libc::EOPNOTSUPP => FsVerityError::UnsupportedKernelOrFilesystem,
        libc::EISDIR => FsVerityError::NotRegularFile,
        libc::EINVAL => FsVerityError::InvalidConfig,
        other => FsVerityError::Io(io::Error::from_raw_os_error(other)),
    }
}

fn map_measure_errno(raw: i32) -> FsVerityError {
    match raw {
        libc::ENODATA => FsVerityError::NotEnabled,
        libc::ENOTTY | libc::EOPNOTSUPP => FsVerityError::UnsupportedKernelOrFilesystem,
        libc::EOVERFLOW => FsVerityError::UnexpectedDigestFormat,
        other => FsVerityError::Io(io::Error::from_raw_os_error(other)),
    }
}

fn map_getflags_errno(raw: i32) -> FsVerityError {
    match raw {
        libc::ENOTTY | libc::EOPNOTSUPP => FsVerityError::UnsupportedKernelOrFilesystem,
        other => FsVerityError::Io(io::Error::from_raw_os_error(other)),
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FsverityEnableArg {
    version: u32,
    hash_algorithm: u32,
    block_size: u32,
    salt_size: u32,
    salt_ptr: u64,
    sig_size: u32,
    __reserved1: u32,
    sig_ptr: u64,
    __reserved2: [u64; 11],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct FsverityDigestHeader {
    digest_algorithm: u16,
    digest_size: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FsveritySha256DigestBuf {
    header: FsverityDigestHeader,
    digest: [u8; SHA256_DIGEST_SIZE],
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::mem::{align_of, size_of};
    use std::os::fd::AsFd;

    use super::*;

    #[test]
    fn uapi_struct_layouts_match_linux_headers() {
        assert_eq!(size_of::<FsverityEnableArg>(), 128);
        assert_eq!(align_of::<FsverityEnableArg>(), 8);
        assert_eq!(size_of::<FsverityDigestHeader>(), 4);
        assert_eq!(align_of::<FsverityDigestHeader>(), 2);
        assert_eq!(size_of::<FsveritySha256DigestBuf>(), 36);
        assert_eq!(align_of::<FsveritySha256DigestBuf>(), 2);
    }

    #[test]
    fn ioctl_opcodes_match_linux_uapi() {
        assert_eq!(FS_IOC_ENABLE_VERITY, 0x4080_6685);
        assert_eq!(FS_IOC_MEASURE_VERITY, 0xC004_6686);
        #[cfg(target_pointer_width = "64")]
        assert_eq!(FS_IOC_GETFLAGS, 0x8008_6601);
    }

    #[test]
    fn config_validates_power_of_two_block_size_bounds() {
        let default = FsVerityConfig::default();
        assert_eq!(default.version(), 1);
        assert_eq!(
            default.hash_algorithm(),
            FsVerityConfig::FS_VERITY_HASH_ALG_SHA256
        );
        assert_eq!(default.block_size(), FsVerityConfig::DEFAULT_BLOCK_SIZE);
        assert_eq!(default.salt_size(), 0);
        assert_eq!(default.sig_size(), 0);

        for block_size in [1024, 2048, 4096, 8192, 16384, 32768, 65536] {
            let config = FsVerityConfig::new(block_size)
                .unwrap_or_else(|err| panic!("valid block size {block_size}: {err}"));
            assert_eq!(config.block_size(), block_size);
        }

        for invalid in [0, 1, 512, 1023, 1536, 4095, 4097, 65535, 131_072] {
            assert!(matches!(
                FsVerityConfig::new(invalid),
                Err(FsVerityError::InvalidConfig)
            ));
        }
    }

    #[test]
    fn digest_hex_round_trips_and_rejects_non_canonical_inputs() {
        let mut bytes = [0u8; 32];
        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte = (index as u8).wrapping_mul(7).wrapping_add(0x10);
        }
        let digest = FsVerityDigest::from_bytes(bytes);
        let hex = digest.to_hex();
        assert_eq!(hex.len(), 64);
        assert_eq!(digest.to_string(), hex);

        let parsed = hex
            .parse::<FsVerityDigest>()
            .unwrap_or_else(|err| panic!("parse valid digest: {err}"));
        assert_eq!(parsed, digest);
        assert_eq!(parsed.as_bytes(), &bytes);

        let uppercase = hex.to_uppercase();
        assert!(matches!(
            uppercase.parse::<FsVerityDigest>(),
            Err(FsVerityError::UnexpectedDigestFormat)
        ));
        assert!(matches!(
            "00".parse::<FsVerityDigest>(),
            Err(FsVerityError::UnexpectedDigestFormat)
        ));
        let mut bad_char = hex.clone();
        bad_char.replace_range(0..1, "g");
        assert!(matches!(
            bad_char.parse::<FsVerityDigest>(),
            Err(FsVerityError::UnexpectedDigestFormat)
        ));
    }

    #[test]
    fn filesystem_magic_validation_matches_supported_filesystems() {
        assert!(is_supported_verity_filesystem(EXT4_SUPER_MAGIC as i64));
        assert!(is_supported_verity_filesystem(F2FS_SUPER_MAGIC as i64));
        assert!(is_supported_verity_filesystem(BTRFS_SUPER_MAGIC as i64));
        assert!(!is_supported_verity_filesystem(libc::TMPFS_MAGIC));
    }

    #[test]
    fn errno_mappings_classify_all_known_kernel_errors() {
        assert!(matches!(
            map_enable_errno(libc::ETXTBSY),
            FsVerityError::WritersOpen
        ));
        assert!(matches!(
            map_enable_errno(libc::EEXIST),
            FsVerityError::AlreadyEnabled
        ));
        assert!(matches!(
            map_enable_errno(libc::EDQUOT),
            FsVerityError::QuotaExceeded
        ));
        assert!(matches!(
            map_enable_errno(libc::ENOTTY),
            FsVerityError::UnsupportedKernelOrFilesystem
        ));
        assert!(matches!(
            map_enable_errno(libc::EOPNOTSUPP),
            FsVerityError::UnsupportedKernelOrFilesystem
        ));
        assert!(matches!(
            map_enable_errno(libc::EISDIR),
            FsVerityError::NotRegularFile
        ));
        assert!(matches!(
            map_enable_errno(libc::EINVAL),
            FsVerityError::InvalidConfig
        ));
        assert!(matches!(
            map_enable_errno(libc::EACCES),
            FsVerityError::PermissionDenied
        ));
        assert!(matches!(map_enable_errno(libc::EIO), FsVerityError::Io(_)));

        assert!(matches!(
            map_measure_errno(libc::ENODATA),
            FsVerityError::NotEnabled
        ));
        assert!(matches!(
            map_measure_errno(libc::EOPNOTSUPP),
            FsVerityError::UnsupportedKernelOrFilesystem
        ));
        assert!(matches!(
            map_measure_errno(libc::EOVERFLOW),
            FsVerityError::UnexpectedDigestFormat
        ));
        assert!(matches!(map_measure_errno(libc::EIO), FsVerityError::Io(_)));

        assert!(matches!(
            map_getflags_errno(libc::ENOTTY),
            FsVerityError::UnsupportedKernelOrFilesystem
        ));
        assert!(matches!(
            map_getflags_errno(libc::EPERM),
            FsVerityError::Io(_)
        ));
    }

    #[test]
    fn directory_descriptors_fail_closed_as_not_regular_file() {
        let dir = File::open("/").unwrap_or_else(|err| panic!("open /: {err}"));
        assert!(matches!(
            enable_verity(dir.as_fd(), FsVerityConfig::default()),
            Err(FsVerityError::NotRegularFile)
        ));
        assert!(matches!(
            measure_verity(dir.as_fd()),
            Err(FsVerityError::NotRegularFile)
        ));
        assert!(matches!(
            is_verity_enabled(dir.as_fd()),
            Err(FsVerityError::NotRegularFile)
        ));
    }
}
