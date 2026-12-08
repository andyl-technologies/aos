//! Pure-Rust Linux FUSE 7.40 `/dev/fuse` wire protocol framing.
//!
//! Encodes and decodes Linux `<linux/fuse.h>` little-endian binary messages
//! without linking `libfuse` and without `unsafe` code.

use terrane_mount::mount::MountAttr;
use terrane_wire::Errno;

use crate::error::FuseError;
use crate::state::{Dirent, MAX_STACK_DEPTH, Reply, Request, Statfs, Timeout, WriteOp};

/// FUSE protocol major version (`7`).
pub const FUSE_KERNEL_VERSION: u32 = 7;

/// FUSE protocol minor version implemented (`40`, introducing `FUSE_PASSTHROUGH`).
pub const FUSE_KERNEL_MINOR_VERSION: u32 = 40;

/// Minimum FUSE read buffer size required by the Linux kernel (`8192` bytes).
pub const FUSE_MIN_READ_BUFFER: usize = 8192;

/// Default per-worker `/dev/fuse` read buffer size (header + 128 KiB payload).
pub const FUSE_READ_BUFFER_SIZE: usize = 128 * 1024 + 4096;

/// Maximum single `FUSE_READ` reply payload allocation size (1 MiB).
pub const MAX_FUSE_READ_SIZE: usize = 1024 * 1024;

/// Largest Linux kernel page size assumed when bounding `fuse_init_out.max_pages`
/// (64 KiB, covering `aarch64` 64 KiB-page kernels).
pub const MAX_KERNEL_PAGE_SIZE: usize = 64 * 1024;

/// Negotiated `fuse_init_out.max_pages` ceiling (`16`), guaranteeing
/// `max_pages * page_size <= MAX_FUSE_READ_SIZE` on 4 KiB, 16 KiB, and 64 KiB
/// page-size Linux kernels.
pub const MAX_FUSE_PAGES: u16 = (MAX_FUSE_READ_SIZE / MAX_KERNEL_PAGE_SIZE) as u16;

/// Fixed byte length of `struct fuse_in_header`.
pub const FUSE_IN_HEADER_LEN: usize = 40;

/// Fixed byte length of `struct fuse_out_header`.
pub const FUSE_OUT_HEADER_LEN: usize = 16;

/// Fixed byte length of `struct fuse_entry_out`.
pub const FUSE_ENTRY_OUT_LEN: usize = 128;

/// Fixed byte length of `struct fuse_attr_out`.
pub const FUSE_ATTR_OUT_LEN: usize = 104;

/// Fixed byte length of `struct fuse_open_out`.
pub const FUSE_OPEN_OUT_LEN: usize = 16;

/// Fixed byte length of `struct fuse_init_out`.
pub const FUSE_INIT_OUT_LEN: usize = 64;

/// Fixed byte length of `struct fuse_kstatfs`.
pub const FUSE_KSTATFS_LEN: usize = 80;

// Linux <linux/fuse.h> opcodes.
const FUSE_LOOKUP: u32 = 1;
const FUSE_FORGET: u32 = 2;
const FUSE_GETATTR: u32 = 3;
const FUSE_SETATTR: u32 = 4;
const FUSE_READLINK: u32 = 5;
const FUSE_SYMLINK: u32 = 6;
const FUSE_MKNOD: u32 = 8;
const FUSE_MKDIR: u32 = 9;
const FUSE_UNLINK: u32 = 10;
const FUSE_RMDIR: u32 = 11;
const FUSE_RENAME: u32 = 12;
const FUSE_LINK: u32 = 13;
const FUSE_OPEN: u32 = 14;
const FUSE_READ: u32 = 15;
const FUSE_WRITE: u32 = 16;
const FUSE_STATFS: u32 = 17;
const FUSE_RELEASE: u32 = 18;
const FUSE_SETXATTR: u32 = 21;
const FUSE_REMOVEXATTR: u32 = 24;
const FUSE_INIT: u32 = 26;
const FUSE_OPENDIR: u32 = 27;
const FUSE_READDIR: u32 = 28;
const FUSE_RELEASEDIR: u32 = 29;
const FUSE_CREATE: u32 = 35;
const FUSE_INTERRUPT: u32 = 36;
const FUSE_DESTROY: u32 = 38;
const FUSE_BATCH_FORGET: u32 = 42;
const FUSE_FALLOCATE: u32 = 43;
const FUSE_READDIRPLUS: u32 = 44;
const FUSE_RENAME2: u32 = 45;
const FUSE_COPY_FILE_RANGE: u32 = 47;
const FUSE_TMPFILE: u32 = 51;
const FUSE_COPY_FILE_RANGE_64: u32 = 53;

/// `FUSE_ASYNC_READ` capability flag.
pub const FUSE_ASYNC_READ: u64 = 1 << 0;

/// `FUSE_DO_READDIRPLUS` capability flag.
pub const FUSE_DO_READDIRPLUS: u64 = 1 << 13;

/// `FUSE_READDIRPLUS_AUTO` capability flag.
pub const FUSE_READDIRPLUS_AUTO: u64 = 1 << 14;

/// `FUSE_PARALLEL_DIROPS` capability flag.
pub const FUSE_PARALLEL_DIROPS: u64 = 1 << 18;

/// `FUSE_MAX_PAGES` capability flag allowing `fuse_init_out.max_pages`.
pub const FUSE_MAX_PAGES: u64 = 1 << 22;

/// `FUSE_CACHE_SYMLINKS` capability flag allowing kernel caching of immutable symlinks.
pub const FUSE_CACHE_SYMLINKS: u64 = 1 << 23;

/// `FUSE_INIT_EXT` capability flag enabling 64-bit `flags2` negotiation.
pub const FUSE_INIT_EXT: u64 = 1 << 30;

/// `FUSE_PASSTHROUGH` capability flag (bit 37, i.e., bit 5 of `flags2`).
pub const FUSE_PASSTHROUGH: u64 = 1 << 37;

/// `FUSE_ALLOW_IDMAP` capability flag (bit 40, i.e., bit 8 of `flags2`).
pub const FUSE_ALLOW_IDMAP: u64 = 1 << 40;

/// `FOPEN_KEEP_CACHE`: allow kernel page cache reuse across opens of immutable files.
pub const FOPEN_KEEP_CACHE: u32 = 1 << 1;

/// `FOPEN_CACHE_DIR`: allow kernel caching of immutable directory listings.
pub const FOPEN_CACHE_DIR: u32 = 1 << 3;

/// `FOPEN_PASSTHROUGH`: redirect file reads/writes to the registered backing fd.
pub const FOPEN_PASSTHROUGH: u32 = 1 << 7;

// Standard Linux open(2) write-intent flags.
const O_ACCMODE: u32 = 0o3;
const O_RDONLY: u32 = 0o0;
const O_CREAT: u32 = 0o100;
const O_TRUNC: u32 = 0o1000;
const O_APPEND: u32 = 0o2000;

/// Decoded `struct fuse_in_header`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InHeader {
    /// Total frame byte length including this 40-byte header.
    pub len: u32,
    /// Kernel FUSE opcode (`FUSE_*`).
    pub opcode: u32,
    /// Unique request identifier echoed in `fuse_out_header`.
    pub unique: u64,
    /// Target inode number (`nodeid`).
    pub nodeid: u64,
    /// Calling process UID.
    pub uid: u32,
    /// Calling process GID.
    pub gid: u32,
    /// Calling process PID.
    pub pid: u32,
}

/// Decoded `struct fuse_init_in`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InitIn {
    /// Kernel FUSE major protocol version.
    pub major: u32,
    /// Kernel FUSE minor protocol version.
    pub minor: u32,
    /// Maximum kernel readahead in bytes.
    pub max_readahead: u32,
    /// Combined 64-bit capability flags (`flags | (flags2 << 32)`).
    pub flags: u64,
}

/// Encoded `struct fuse_init_out` parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InitOut {
    /// Negotiated major protocol version (`7`).
    pub major: u32,
    /// Negotiated minor protocol version (`<= 40`).
    pub minor: u32,
    /// Negotiated max readahead in bytes.
    pub max_readahead: u32,
    /// Combined 64-bit negotiated capability flags.
    pub flags: u64,
    /// Maximum background requests (`0` uses kernel default).
    pub max_background: u16,
    /// Congestion threshold (`0` uses kernel default).
    pub congestion_threshold: u16,
    /// Maximum write size in bytes (`4096`, required by Linux FUSE even on read-only mounts).
    pub max_write: u32,
    /// Timestamp granularity in nanoseconds (`1_000_000_000`, 1s).
    pub time_gran: u32,
    /// Maximum pages per request.
    pub max_pages: u16,
    /// Backing filesystem stack depth (`MAX_STACK_DEPTH = 1` when passthrough is negotiated).
    pub max_stack_depth: u32,
}

impl InitOut {
    /// Negotiates `FUSE_INIT` response parameters against the kernel's [`InitIn`].
    ///
    /// Rejects any kernel major version other than [`FUSE_KERNEL_VERSION`] (`7`).
    /// Negotiates `FUSE_ASYNC_READ`, `FUSE_DO_READDIRPLUS`,
    /// `FUSE_READDIRPLUS_AUTO`, `FUSE_PARALLEL_DIROPS`, `FUSE_MAX_PAGES`,
    /// `FUSE_CACHE_SYMLINKS`, `FUSE_INIT_EXT`, `FUSE_ALLOW_IDMAP` (when
    /// `FUSE_INIT_EXT` is offered), and `FUSE_PASSTHROUGH` with
    /// [`MAX_STACK_DEPTH`] (`1`) when `want_passthrough` is `true`, minor `>= 40`,
    /// and the kernel offered both `FUSE_INIT_EXT` and `FUSE_PASSTHROUGH`.
    ///
    /// # Errors
    ///
    /// Returns [`FuseError::Protocol`] if `init_in.major != FUSE_KERNEL_VERSION`.
    pub fn negotiate(init_in: InitIn, want_passthrough: bool) -> Result<(Self, bool), FuseError> {
        if init_in.major != FUSE_KERNEL_VERSION {
            return Err(FuseError::Protocol {
                detail: "unsupported FUSE major protocol version (expected 7)",
            });
        }

        let minor = init_in.minor.min(FUSE_KERNEL_MINOR_VERSION);
        let base_caps = FUSE_ASYNC_READ
            | FUSE_DO_READDIRPLUS
            | FUSE_READDIRPLUS_AUTO
            | FUSE_PARALLEL_DIROPS
            | FUSE_MAX_PAGES
            | FUSE_CACHE_SYMLINKS
            | FUSE_INIT_EXT;
        let mut flags = init_in.flags & base_caps;

        let has_init_ext = (init_in.flags & FUSE_INIT_EXT) != 0;
        if has_init_ext {
            flags |= init_in.flags & FUSE_ALLOW_IDMAP;
        }

        let passthrough = want_passthrough
            && minor >= 40
            && has_init_ext
            && (init_in.flags & FUSE_PASSTHROUGH) != 0;

        let max_stack_depth = if passthrough {
            flags |= FUSE_PASSTHROUGH;
            MAX_STACK_DEPTH
        } else {
            0
        };

        Ok((
            Self {
                major: FUSE_KERNEL_VERSION,
                minor,
                max_readahead: init_in.max_readahead,
                flags,
                max_background: 0,
                congestion_threshold: 0,
                max_write: 4096,
                time_gran: 1_000_000_000,
                max_pages: MAX_FUSE_PAGES,
                max_stack_depth,
            },
            passthrough,
        ))
    }
}

/// Decoded payload of one `/dev/fuse` request frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameBody {
    /// `FUSE_INIT` handshake.
    Init(InitIn),
    /// `FUSE_INTERRUPT` notification for an in-flight request (expects no reply).
    Interrupt {
        /// Unique identifier of the request the kernel wants interrupted.
        unique_to_interrupt: u64,
    },
    /// `FUSE_BATCH_FORGET` containing `(nodeid, nlookup)` pairs.
    BatchForget(Vec<(u64, u64)>),
    /// Standard request handled by [`crate::state::step`].
    Request(Request),
}

/// Complete decoded `/dev/fuse` request frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedFrame {
    /// 40-byte request header.
    pub header: InHeader,
    /// Decoded request body.
    pub body: FrameBody,
}

fn read_u32(buf: &[u8], offset: usize) -> Result<u32, FuseError> {
    let slice = buf.get(offset..offset + 4).ok_or(FuseError::Protocol {
        detail: "truncated u32 field",
    })?;
    let mut arr = [0u8; 4];
    arr.copy_from_slice(slice);
    Ok(u32::from_le_bytes(arr))
}

fn read_u64(buf: &[u8], offset: usize) -> Result<u64, FuseError> {
    let slice = buf.get(offset..offset + 8).ok_or(FuseError::Protocol {
        detail: "truncated u64 field",
    })?;
    let mut arr = [0u8; 8];
    arr.copy_from_slice(slice);
    Ok(u64::from_le_bytes(arr))
}

/// Parses one raw `/dev/fuse` frame into a [`ParsedFrame`].
///
/// # Errors
///
/// Returns [`FuseError::Protocol`] if the buffer is shorter than 40 bytes,
/// inconsistent with `header.len`, or truncated for the opcode's body.
pub fn parse_frame(buf: &[u8]) -> Result<ParsedFrame, FuseError> {
    if buf.len() < FUSE_IN_HEADER_LEN {
        return Err(FuseError::Protocol {
            detail: "frame shorter than 40-byte fuse_in_header",
        });
    }

    let len = read_u32(buf, 0)?;
    let opcode = read_u32(buf, 4)?;
    let unique = read_u64(buf, 8)?;
    let nodeid = read_u64(buf, 16)?;
    let uid = read_u32(buf, 24)?;
    let gid = read_u32(buf, 28)?;
    let pid = read_u32(buf, 32)?;

    let len_usize = usize::try_from(len).map_err(|_| FuseError::Protocol {
        detail: "frame length exceeds usize",
    })?;
    if len_usize < FUSE_IN_HEADER_LEN || len_usize > buf.len() {
        return Err(FuseError::Protocol {
            detail: "fuse_in_header.len out of bounds",
        });
    }

    let header = InHeader {
        len,
        opcode,
        unique,
        nodeid,
        uid,
        gid,
        pid,
    };
    let payload = &buf[FUSE_IN_HEADER_LEN..len_usize];

    let body = match opcode {
        FUSE_INIT => {
            let major = read_u32(payload, 0)?;
            let minor = read_u32(payload, 4)?;
            let max_readahead = read_u32(payload, 8)?;
            let flags_lo = u64::from(read_u32(payload, 12)?);
            let flags_hi = if (flags_lo & FUSE_INIT_EXT) != 0 && payload.len() >= 20 {
                u64::from(read_u32(payload, 16)?) << 32
            } else {
                0
            };
            FrameBody::Init(InitIn {
                major,
                minor,
                max_readahead,
                flags: flags_lo | flags_hi,
            })
        }
        FUSE_LOOKUP => {
            let nul_pos = payload
                .iter()
                .position(|&b| b == 0)
                .ok_or(FuseError::Protocol {
                    detail: "FUSE_LOOKUP name missing NUL terminator",
                })?;
            FrameBody::Request(Request::Lookup {
                parent: nodeid,
                name: payload[..nul_pos].to_vec(),
            })
        }
        FUSE_FORGET => {
            let nlookup = read_u64(payload, 0)?;
            FrameBody::Request(Request::Forget {
                ino: nodeid,
                count: nlookup,
            })
        }
        FUSE_BATCH_FORGET => {
            let count = read_u32(payload, 0)? as usize;
            let needed = count.checked_mul(16).and_then(|n| n.checked_add(8)).ok_or(
                FuseError::Protocol {
                    detail: "FUSE_BATCH_FORGET count overflow",
                },
            )?;
            if payload.len() < needed {
                return Err(FuseError::Protocol {
                    detail: "truncated FUSE_BATCH_FORGET payload",
                });
            }
            let mut items = Vec::with_capacity(count);
            for i in 0..count {
                let off = 8 + i * 16;
                items.push((read_u64(payload, off)?, read_u64(payload, off + 8)?));
            }
            FrameBody::BatchForget(items)
        }
        FUSE_GETATTR => FrameBody::Request(Request::Getattr { ino: nodeid }),
        FUSE_READLINK => FrameBody::Request(Request::Readlink { ino: nodeid }),
        FUSE_OPENDIR => FrameBody::Request(Request::Opendir { ino: nodeid }),
        FUSE_READDIR => {
            let fh = read_u64(payload, 0)?;
            let offset = read_u64(payload, 8)?;
            let size = read_u32(payload, 16)? as usize;
            FrameBody::Request(Request::Readdir {
                ino: nodeid,
                handle: fh,
                offset,
                size,
            })
        }
        FUSE_READDIRPLUS => {
            let fh = read_u64(payload, 0)?;
            let offset = read_u64(payload, 8)?;
            let size = read_u32(payload, 16)? as usize;
            FrameBody::Request(Request::Readdirplus {
                ino: nodeid,
                handle: fh,
                offset,
                size,
            })
        }
        FUSE_RELEASEDIR => {
            let fh = read_u64(payload, 0)?;
            FrameBody::Request(Request::Releasedir {
                ino: nodeid,
                handle: fh,
            })
        }
        FUSE_OPEN => {
            let flags = read_u32(payload, 0)?;
            let writing =
                (flags & O_ACCMODE) != O_RDONLY || (flags & (O_CREAT | O_TRUNC | O_APPEND)) != 0;
            FrameBody::Request(Request::OpenFile {
                ino: nodeid,
                writing,
            })
        }
        FUSE_READ => {
            let fh = read_u64(payload, 0)?;
            let offset = read_u64(payload, 8)?;
            let size = read_u32(payload, 16)? as usize;
            FrameBody::Request(Request::Read {
                ino: nodeid,
                handle: fh,
                offset,
                size,
            })
        }
        FUSE_RELEASE => {
            let fh = read_u64(payload, 0)?;
            FrameBody::Request(Request::Release {
                ino: nodeid,
                handle: fh,
            })
        }
        FUSE_STATFS => FrameBody::Request(Request::Statfs),
        FUSE_DESTROY => FrameBody::Request(Request::Destroy),
        FUSE_SETATTR => FrameBody::Request(Request::Write {
            op: WriteOp::Setattr,
            ino: nodeid,
        }),
        FUSE_MKNOD => FrameBody::Request(Request::Write {
            op: WriteOp::Mknod,
            ino: nodeid,
        }),
        FUSE_MKDIR => FrameBody::Request(Request::Write {
            op: WriteOp::Mkdir,
            ino: nodeid,
        }),
        FUSE_UNLINK => FrameBody::Request(Request::Write {
            op: WriteOp::Unlink,
            ino: nodeid,
        }),
        FUSE_RMDIR => FrameBody::Request(Request::Write {
            op: WriteOp::Rmdir,
            ino: nodeid,
        }),
        FUSE_SYMLINK => FrameBody::Request(Request::Write {
            op: WriteOp::Symlink,
            ino: nodeid,
        }),
        FUSE_RENAME | FUSE_RENAME2 => FrameBody::Request(Request::Write {
            op: WriteOp::Rename,
            ino: nodeid,
        }),
        FUSE_LINK => FrameBody::Request(Request::Write {
            op: WriteOp::Link,
            ino: nodeid,
        }),
        FUSE_WRITE => FrameBody::Request(Request::Write {
            op: WriteOp::Write,
            ino: nodeid,
        }),
        FUSE_CREATE | FUSE_TMPFILE => FrameBody::Request(Request::Write {
            op: WriteOp::Create,
            ino: nodeid,
        }),
        FUSE_INTERRUPT => {
            let unique_to_interrupt = read_u64(payload, 0)?;
            FrameBody::Interrupt {
                unique_to_interrupt,
            }
        }
        FUSE_SETXATTR => FrameBody::Request(Request::Write {
            op: WriteOp::Setxattr,
            ino: nodeid,
        }),
        FUSE_REMOVEXATTR => FrameBody::Request(Request::Write {
            op: WriteOp::Removexattr,
            ino: nodeid,
        }),
        FUSE_FALLOCATE => FrameBody::Request(Request::Write {
            op: WriteOp::Fallocate,
            ino: nodeid,
        }),
        FUSE_COPY_FILE_RANGE | FUSE_COPY_FILE_RANGE_64 => FrameBody::Request(Request::Write {
            op: WriteOp::CopyFileRange,
            ino: nodeid,
        }),
        _ => FrameBody::Request(Request::Other),
    };

    Ok(ParsedFrame { header, body })
}

fn push_out_header(out: &mut Vec<u8>, total_len: usize, error: i32, unique: u64) {
    let len_u32 = u32::try_from(total_len).unwrap_or(u32::MAX);
    out.extend_from_slice(&len_u32.to_le_bytes());
    out.extend_from_slice(&error.to_le_bytes());
    out.extend_from_slice(&unique.to_le_bytes());
}

fn push_fuse_attr(out: &mut Vec<u8>, ino: u64, attr: &MountAttr) {
    out.extend_from_slice(&ino.to_le_bytes());
    out.extend_from_slice(&attr.size.to_le_bytes());
    out.extend_from_slice(&attr.blocks.to_le_bytes());
    out.extend_from_slice(&attr.time.to_le_bytes()); // atime
    out.extend_from_slice(&attr.time.to_le_bytes()); // mtime
    out.extend_from_slice(&attr.time.to_le_bytes()); // ctime
    out.extend_from_slice(&0u32.to_le_bytes()); // atimensec
    out.extend_from_slice(&0u32.to_le_bytes()); // mtimensec
    out.extend_from_slice(&0u32.to_le_bytes()); // ctimensec
    out.extend_from_slice(&attr.st_mode().to_le_bytes());
    out.extend_from_slice(&attr.nlink.to_le_bytes());
    out.extend_from_slice(&attr.uid.to_le_bytes());
    out.extend_from_slice(&attr.gid.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // rdev
    out.extend_from_slice(&4096u32.to_le_bytes()); // blksize
    out.extend_from_slice(&0u32.to_le_bytes()); // flags
}

fn push_entry_out(out: &mut Vec<u8>, ino: u64, attr: &MountAttr, valid: Timeout) {
    let valid_secs = valid.seconds();
    out.extend_from_slice(&ino.to_le_bytes()); // nodeid
    out.extend_from_slice(&0u64.to_le_bytes()); // generation
    out.extend_from_slice(&valid_secs.to_le_bytes()); // entry_valid
    out.extend_from_slice(&valid_secs.to_le_bytes()); // attr_valid
    out.extend_from_slice(&0u32.to_le_bytes()); // entry_valid_nsec
    out.extend_from_slice(&0u32.to_le_bytes()); // attr_valid_nsec
    push_fuse_attr(out, ino, attr);
}

fn push_dirent(out: &mut Vec<u8>, dirent: &Dirent) {
    let name_len = u32::try_from(dirent.name.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&dirent.ino.to_le_bytes());
    out.extend_from_slice(&dirent.next.to_le_bytes());
    out.extend_from_slice(&name_len.to_le_bytes());
    out.extend_from_slice(&dirent.kind.dirent_type().to_le_bytes());
    out.extend_from_slice(&dirent.name);
    let pad = (8 - (dirent.name.len() % 8)) % 8;
    out.resize(out.len() + pad, 0);
}

/// Encodes a `FUSE_INIT` response frame (`fuse_out_header` + `fuse_init_out`).
#[must_use]
pub fn encode_init_out(unique: u64, init: &InitOut) -> Vec<u8> {
    let mut out = Vec::with_capacity(FUSE_OUT_HEADER_LEN + FUSE_INIT_OUT_LEN);
    push_out_header(&mut out, FUSE_OUT_HEADER_LEN + FUSE_INIT_OUT_LEN, 0, unique);
    let flags_lo = (init.flags & 0xFFFF_FFFF) as u32;
    let flags_hi = (init.flags >> 32) as u32;
    out.extend_from_slice(&init.major.to_le_bytes());
    out.extend_from_slice(&init.minor.to_le_bytes());
    out.extend_from_slice(&init.max_readahead.to_le_bytes());
    out.extend_from_slice(&flags_lo.to_le_bytes());
    out.extend_from_slice(&init.max_background.to_le_bytes());
    out.extend_from_slice(&init.congestion_threshold.to_le_bytes());
    out.extend_from_slice(&init.max_write.to_le_bytes());
    out.extend_from_slice(&init.time_gran.to_le_bytes());
    out.extend_from_slice(&init.max_pages.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // map_alignment
    out.extend_from_slice(&flags_hi.to_le_bytes());
    out.extend_from_slice(&init.max_stack_depth.to_le_bytes());
    out.resize(FUSE_OUT_HEADER_LEN + FUSE_INIT_OUT_LEN, 0); // unused[6]
    out
}

/// Encodes a negative Linux errno FUSE reply frame.
#[must_use]
pub fn encode_errno(unique: u64, errno: Errno) -> Vec<u8> {
    let mut out = Vec::with_capacity(FUSE_OUT_HEADER_LEN);
    let neg = -(errno.code() as i32);
    push_out_header(&mut out, FUSE_OUT_HEADER_LEN, neg, unique);
    out
}

fn encode_statfs(unique: u64, s: &Statfs) -> Vec<u8> {
    let mut out = Vec::with_capacity(FUSE_OUT_HEADER_LEN + FUSE_KSTATFS_LEN);
    push_out_header(&mut out, FUSE_OUT_HEADER_LEN + FUSE_KSTATFS_LEN, 0, unique);
    out.extend_from_slice(&s.blocks.to_le_bytes()); // blocks
    out.extend_from_slice(&s.blocks.to_le_bytes()); // bfree
    out.extend_from_slice(&s.blocks.to_le_bytes()); // bavail
    out.extend_from_slice(&s.files.to_le_bytes()); // files
    out.extend_from_slice(&s.files_free.to_le_bytes()); // ffree
    let bsize = u32::try_from(s.block_size).unwrap_or(4096);
    let namelen = u32::try_from(s.name_max).unwrap_or(255);
    out.extend_from_slice(&bsize.to_le_bytes());
    out.extend_from_slice(&namelen.to_le_bytes());
    out.extend_from_slice(&bsize.to_le_bytes()); // frsize
    out.resize(FUSE_OUT_HEADER_LEN + FUSE_KSTATFS_LEN, 0); // padding + spare[6]
    out
}

/// Encodes a [`Reply`] into its `/dev/fuse` wire frame, returning `None` for
/// [`Reply::Silent`].
#[must_use]
pub fn encode_reply(unique: u64, reply: &Reply, is_dir_open: bool) -> Option<Vec<u8>> {
    match reply {
        Reply::Silent => None,
        Reply::Error(errno) => Some(encode_errno(unique, *errno)),
        Reply::Ok => {
            let mut out = Vec::with_capacity(FUSE_OUT_HEADER_LEN);
            push_out_header(&mut out, FUSE_OUT_HEADER_LEN, 0, unique);
            Some(out)
        }
        Reply::Entry { ino, attr, valid } => {
            let mut out = Vec::with_capacity(FUSE_OUT_HEADER_LEN + FUSE_ENTRY_OUT_LEN);
            push_out_header(
                &mut out,
                FUSE_OUT_HEADER_LEN + FUSE_ENTRY_OUT_LEN,
                0,
                unique,
            );
            push_entry_out(&mut out, *ino, attr, *valid);
            Some(out)
        }
        Reply::Attr { ino, attr, valid } => {
            let mut out = Vec::with_capacity(FUSE_OUT_HEADER_LEN + FUSE_ATTR_OUT_LEN);
            push_out_header(&mut out, FUSE_OUT_HEADER_LEN + FUSE_ATTR_OUT_LEN, 0, unique);
            out.extend_from_slice(&valid.seconds().to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes()); // attr_valid_nsec
            out.extend_from_slice(&0u32.to_le_bytes()); // dummy
            push_fuse_attr(&mut out, *ino, attr);
            Some(out)
        }
        Reply::Link(target) | Reply::Data(target) => {
            let total = FUSE_OUT_HEADER_LEN + target.len();
            let mut out = Vec::with_capacity(total);
            push_out_header(&mut out, total, 0, unique);
            out.extend_from_slice(target);
            Some(out)
        }
        Reply::Opened { handle, backing } => {
            // An out-of-range synthetic `backing_id > i32::MAX` cannot be
            // represented in `fuse_open_out.backing_id`; clear
            // `FOPEN_PASSTHROUGH` and fall back to buffered read-only open
            // flags rather than emitting `FOPEN_PASSTHROUGH` with `0`.
            let (open_flags, backing_id): (u32, i32) =
                match backing.and_then(|id| i32::try_from(id).ok()) {
                    Some(valid_id) => (FOPEN_PASSTHROUGH, valid_id),
                    None => {
                        let mut flags = FOPEN_KEEP_CACHE;
                        if is_dir_open {
                            flags |= FOPEN_CACHE_DIR;
                        }
                        (flags, 0)
                    }
                };
            let mut out = Vec::with_capacity(FUSE_OUT_HEADER_LEN + FUSE_OPEN_OUT_LEN);
            push_out_header(&mut out, FUSE_OUT_HEADER_LEN + FUSE_OPEN_OUT_LEN, 0, unique);
            out.extend_from_slice(&handle.to_le_bytes());
            out.extend_from_slice(&open_flags.to_le_bytes());
            out.extend_from_slice(&backing_id.to_le_bytes());
            Some(out)
        }
        Reply::Entries(dirents) => {
            let mut body = Vec::new();
            for d in dirents {
                push_dirent(&mut body, d);
            }
            let total = FUSE_OUT_HEADER_LEN + body.len();
            let mut out = Vec::with_capacity(total);
            push_out_header(&mut out, total, 0, unique);
            out.extend_from_slice(&body);
            Some(out)
        }
        Reply::EntriesPlus { entries, valid } => {
            let mut body = Vec::new();
            for (d, opt_attr) in entries {
                match opt_attr {
                    Some(attr) => push_entry_out(&mut body, d.ino, attr, *valid),
                    // `.` and `..` carry `fuse_entry_out.nodeid = 0` so the
                    // kernel caches no entry and counts no lookup for them.
                    None => body.resize(body.len() + FUSE_ENTRY_OUT_LEN, 0),
                }
                push_dirent(&mut body, d);
            }
            let total = FUSE_OUT_HEADER_LEN + body.len();
            let mut out = Vec::with_capacity(total);
            push_out_header(&mut out, total, 0, unique);
            out.extend_from_slice(&body);
            Some(out)
        }
        Reply::Statfs(s) => Some(encode_statfs(unique, s)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use terrane_mount::mount::{FileKind, UNKNOWN_INO};

    fn make_raw_frame(opcode: u32, unique: u64, nodeid: u64, payload: &[u8]) -> Vec<u8> {
        let len = (FUSE_IN_HEADER_LEN + payload.len()) as u32;
        let mut out = Vec::with_capacity(len as usize);
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&opcode.to_le_bytes());
        out.extend_from_slice(&unique.to_le_bytes());
        out.extend_from_slice(&nodeid.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn init_negotiation_sets_max_stack_depth_1_and_extended_flags() {
        let offered = FUSE_ASYNC_READ
            | FUSE_DO_READDIRPLUS
            | FUSE_READDIRPLUS_AUTO
            | FUSE_PARALLEL_DIROPS
            | FUSE_MAX_PAGES
            | FUSE_CACHE_SYMLINKS
            | FUSE_INIT_EXT
            | FUSE_PASSTHROUGH
            | FUSE_ALLOW_IDMAP;
        let init_in = InitIn {
            major: 7,
            minor: 41,
            max_readahead: 131_072,
            flags: offered,
        };
        let (out, pt) = InitOut::negotiate(init_in, true)
            .unwrap_or_else(|e| panic!("negotiate major 7 failed: {e}"));
        assert!(pt);
        assert_eq!(out.max_stack_depth, 1);
        assert_eq!(out.minor, 40);
        assert_eq!(out.flags, offered);
        assert!(usize::from(out.max_pages) * MAX_KERNEL_PAGE_SIZE <= MAX_FUSE_READ_SIZE);
        let frame = encode_init_out(42, &out);
        assert_eq!(frame.len(), FUSE_OUT_HEADER_LEN + FUSE_INIT_OUT_LEN);

        // Reject unsupported major versions (!= 7).
        let bad_major = InitIn {
            major: 8,
            minor: 0,
            max_readahead: 0,
            flags: 0,
        };
        assert!(InitOut::negotiate(bad_major, false).is_err());
    }

    #[test]
    fn parse_frame_handles_all_supported_opcodes() {
        // INIT (with flags2 via FUSE_INIT_EXT)
        let mut init_payload = Vec::new();
        init_payload.extend_from_slice(&7u32.to_le_bytes());
        init_payload.extend_from_slice(&40u32.to_le_bytes());
        init_payload.extend_from_slice(&65536u32.to_le_bytes());
        init_payload.extend_from_slice(&((FUSE_INIT_EXT | FUSE_MAX_PAGES) as u32).to_le_bytes());
        init_payload.extend_from_slice(
            &(((FUSE_PASSTHROUGH | FUSE_ALLOW_IDMAP) >> 32) as u32).to_le_bytes(),
        );
        let parsed = parse_frame(&make_raw_frame(FUSE_INIT, 1, 0, &init_payload))
            .unwrap_or_else(|e| panic!("parse INIT: {e}"));
        assert!(matches!(parsed.body, FrameBody::Init(i) if (i.flags & FUSE_ALLOW_IDMAP) != 0));

        // LOOKUP
        let parsed = parse_frame(&make_raw_frame(FUSE_LOOKUP, 2, 1, b"foo\0"))
            .unwrap_or_else(|e| panic!("parse LOOKUP: {e}"));
        assert_eq!(
            parsed.body,
            FrameBody::Request(Request::Lookup {
                parent: 1,
                name: b"foo".to_vec(),
            })
        );

        // FORGET & BATCH_FORGET
        let parsed = parse_frame(&make_raw_frame(FUSE_FORGET, 3, 7, &5u64.to_le_bytes()))
            .unwrap_or_else(|e| panic!("parse FORGET: {e}"));
        assert_eq!(
            parsed.body,
            FrameBody::Request(Request::Forget { ino: 7, count: 5 })
        );

        let mut bf = Vec::new();
        bf.extend_from_slice(&1u32.to_le_bytes());
        bf.extend_from_slice(&0u32.to_le_bytes());
        bf.extend_from_slice(&9u64.to_le_bytes());
        bf.extend_from_slice(&2u64.to_le_bytes());
        let parsed = parse_frame(&make_raw_frame(FUSE_BATCH_FORGET, 4, 0, &bf))
            .unwrap_or_else(|e| panic!("parse BATCH_FORGET: {e}"));
        assert_eq!(parsed.body, FrameBody::BatchForget(vec![(9, 2)]));

        // GETATTR, READLINK, OPENDIR, STATFS, DESTROY
        for (op, expected) in [
            (FUSE_GETATTR, Request::Getattr { ino: 5 }),
            (FUSE_READLINK, Request::Readlink { ino: 5 }),
            (FUSE_OPENDIR, Request::Opendir { ino: 5 }),
            (FUSE_STATFS, Request::Statfs),
            (FUSE_DESTROY, Request::Destroy),
        ] {
            let parsed = parse_frame(&make_raw_frame(op, 5, 5, &[]))
                .unwrap_or_else(|e| panic!("parse op {op}: {e}"));
            assert_eq!(parsed.body, FrameBody::Request(expected));
        }

        // READ, READDIR, READDIRPLUS
        let mut r_pay = Vec::new();
        r_pay.extend_from_slice(&11u64.to_le_bytes());
        r_pay.extend_from_slice(&22u64.to_le_bytes());
        r_pay.extend_from_slice(&4096u32.to_le_bytes());
        for (op, expected) in [
            (
                FUSE_READ,
                Request::Read {
                    ino: 5,
                    handle: 11,
                    offset: 22,
                    size: 4096,
                },
            ),
            (
                FUSE_READDIR,
                Request::Readdir {
                    ino: 5,
                    handle: 11,
                    offset: 22,
                    size: 4096,
                },
            ),
            (
                FUSE_READDIRPLUS,
                Request::Readdirplus {
                    ino: 5,
                    handle: 11,
                    offset: 22,
                    size: 4096,
                },
            ),
        ] {
            let parsed = parse_frame(&make_raw_frame(op, 6, 5, &r_pay))
                .unwrap_or_else(|e| panic!("parse op {op}: {e}"));
            assert_eq!(parsed.body, FrameBody::Request(expected));
        }

        // OPEN, RELEASE, RELEASEDIR
        let parsed = parse_frame(&make_raw_frame(FUSE_OPEN, 7, 5, &0u32.to_le_bytes()))
            .unwrap_or_else(|e| panic!("parse OPEN: {e}"));
        assert_eq!(
            parsed.body,
            FrameBody::Request(Request::OpenFile {
                ino: 5,
                writing: false,
            })
        );
        let parsed = parse_frame(&make_raw_frame(FUSE_RELEASE, 8, 5, &11u64.to_le_bytes()))
            .unwrap_or_else(|e| panic!("parse RELEASE: {e}"));
        assert_eq!(
            parsed.body,
            FrameBody::Request(Request::Release { ino: 5, handle: 11 })
        );
        let parsed = parse_frame(&make_raw_frame(FUSE_RELEASEDIR, 9, 5, &11u64.to_le_bytes()))
            .unwrap_or_else(|e| panic!("parse RELEASEDIR: {e}"));
        assert_eq!(
            parsed.body,
            FrameBody::Request(Request::Releasedir { ino: 5, handle: 11 })
        );

        // INTERRUPT (ignored silently, never ENOSYS)
        let parsed = parse_frame(&make_raw_frame(FUSE_INTERRUPT, 10, 0, &99u64.to_le_bytes()))
            .unwrap_or_else(|e| panic!("parse INTERRUPT: {e}"));
        assert_eq!(
            parsed.body,
            FrameBody::Interrupt {
                unique_to_interrupt: 99,
            }
        );

        // All write ops including FUSE_TMPFILE (51) and FUSE_COPY_FILE_RANGE_64 (53) -> EROFS
        for op in [
            FUSE_SETATTR,
            FUSE_MKNOD,
            FUSE_MKDIR,
            FUSE_UNLINK,
            FUSE_RMDIR,
            FUSE_SYMLINK,
            FUSE_RENAME,
            FUSE_RENAME2,
            FUSE_LINK,
            FUSE_WRITE,
            FUSE_CREATE,
            FUSE_TMPFILE,
            FUSE_SETXATTR,
            FUSE_REMOVEXATTR,
            FUSE_FALLOCATE,
            FUSE_COPY_FILE_RANGE,
            FUSE_COPY_FILE_RANGE_64,
        ] {
            let parsed = parse_frame(&make_raw_frame(op, 11, 5, &[]))
                .unwrap_or_else(|e| panic!("parse write op {op}: {e}"));
            assert!(
                matches!(parsed.body, FrameBody::Request(Request::Write { .. })),
                "opcode {op} must map to Request::Write"
            );
        }
    }

    #[test]
    fn readdirplus_dot_encodes_zero_nodeid_and_unknown_dirent_ino() {
        let reply = Reply::EntriesPlus {
            entries: vec![(
                Dirent {
                    ino: UNKNOWN_INO,
                    next: 1,
                    kind: FileKind::Directory,
                    name: b".".to_vec(),
                },
                None,
            )],
            valid: Timeout::Unlimited,
        };
        let Some(frame) = encode_reply(9, &reply, false) else {
            panic!("expected reply frame");
        };
        // 16B out_header + 128B zeroed entry_out + 24B dirent + 8B padded "."
        assert_eq!(frame.len(), 16 + 128 + 32);
        // fuse_entry_out.nodeid == 0
        assert_eq!(&frame[16..24], &0u64.to_le_bytes());
        // fuse_dirent.ino == UNKNOWN_INO
        assert_eq!(&frame[144..152], &UNKNOWN_INO.to_le_bytes());
    }

    #[test]
    fn opened_reply_clears_passthrough_on_out_of_range_backing_id() {
        // Valid in-range backing_id preserves FOPEN_PASSTHROUGH.
        let valid_reply = Reply::Opened {
            handle: 7,
            backing: Some(42),
        };
        let Some(valid_frame) = encode_reply(1, &valid_reply, false) else {
            panic!("expected reply frame");
        };
        assert_eq!(valid_frame.len(), FUSE_OUT_HEADER_LEN + FUSE_OPEN_OUT_LEN);
        assert_eq!(&valid_frame[16..24], &7u64.to_le_bytes());
        assert_eq!(&valid_frame[24..28], &FOPEN_PASSTHROUGH.to_le_bytes());
        assert_eq!(&valid_frame[28..32], &42i32.to_le_bytes());

        // Synthetic backing_id > i32::MAX must clear FOPEN_PASSTHROUGH and fall
        // back to backing_id = 0 without FOPEN_PASSTHROUGH.
        let overflow_id = u64::from(i32::MAX as u32) + 1;
        let overflow_reply = Reply::Opened {
            handle: 9,
            backing: Some(overflow_id),
        };
        let Some(overflow_frame) = encode_reply(2, &overflow_reply, false) else {
            panic!("expected reply frame");
        };
        assert_eq!(
            overflow_frame.len(),
            FUSE_OUT_HEADER_LEN + FUSE_OPEN_OUT_LEN
        );
        let open_flags = u32::from_le_bytes([
            overflow_frame[24],
            overflow_frame[25],
            overflow_frame[26],
            overflow_frame[27],
        ]);
        let backing_id = i32::from_le_bytes([
            overflow_frame[28],
            overflow_frame[29],
            overflow_frame[30],
            overflow_frame[31],
        ]);
        assert_eq!(open_flags & FOPEN_PASSTHROUGH, 0);
        assert_eq!(open_flags, FOPEN_KEEP_CACHE);
        assert_eq!(backing_id, 0);
    }
}
