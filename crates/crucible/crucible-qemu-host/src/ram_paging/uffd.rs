//! On-demand Linux `userfaultfd` fault servicing with sandbox-safe fallback.
//!
//! Unprivileged containers and hardened Linux hosts often restrict
//! `userfaultfd(2)` via `vm.unprivileged_userfaultfd=0` or seccomp filters.
//! [`probe_userfaultfd`] tests kernel availability without failing or panicking,
//! allowing callers to select [`PausedRestoreMode::OnDemandUserfaultfd`] when
//! permitted and [`PausedRestoreMode::EagerFallback`] otherwise.

use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::ptr::NonNull;
use std::thread::{self, JoinHandle};

use crate::ram_policy::{MemoryBudget, MemoryBudgetPermit};

use super::bitset::{HOST_PAGE_SIZE, checked_page_end, validate_host_page_size};
use super::eviction::{RamPagingError, read_exact_at};

// Linux `<linux/userfaultfd.h>` ABI constants (architecture-independent values).
const UFFD_API: u64 = 0xAA;
const UFFD_USER_MODE_ONLY: libc::c_int = 1;
const UFFDIO_REGISTER_MODE_MISSING: u64 = 1;
const UFFD_EVENT_PAGEFAULT: u8 = 0x12;

// `_IOWR(0xAA, nr, size)` ioctl request codes on Linux x86_64 / aarch64.
const UFFDIO_API_IOCTL: libc::c_ulong = 0xC018_AA3F;
const UFFDIO_REGISTER_IOCTL: libc::c_ulong = 0xC020_AA00;
const UFFDIO_COPY_IOCTL: libc::c_ulong = 0xC028_AA03;

#[repr(C)]
struct UffdioApi {
    api: u64,
    features: u64,
    ioctls: u64,
}

#[repr(C)]
struct UffdioRange {
    start: u64,
    len: u64,
}

#[repr(C)]
struct UffdioRegister {
    range: UffdioRange,
    mode: u64,
    ioctls: u64,
}

#[repr(C)]
struct UffdioCopy {
    dst: u64,
    src: u64,
    len: u64,
    mode: u64,
    copy: i64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct UffdMsg {
    event: u8,
    reserved1: u8,
    reserved2: u16,
    reserved3: u32,
    arg: [u64; 3],
}

/// Result of probing Linux `userfaultfd(2)` support in the current environment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserfaultfdAvailability {
    /// `userfaultfd(2)` and `UFFDIO_API` succeeded; on-demand paging is usable.
    Available,
    /// Kernel denied `userfaultfd(2)` (`EPERM` / `EACCES`, e.g. unprivileged sandbox).
    PermissionDenied,
    /// Kernel does not support `userfaultfd(2)` or returned another OS error.
    Unsupported {
        /// Raw `errno` returned by the kernel.
        errno: i32,
    },
}

/// Paused-restore paging strategy chosen after probing host kernel support.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PausedRestoreMode {
    /// Fault pages on demand via [`UserfaultfdPager`].
    OnDemandUserfaultfd,
    /// Fall back to explicit [`super::PagedRamRegion::restore_page_range`] restores.
    EagerFallback {
        /// Reason `userfaultfd` was not selected.
        availability: UserfaultfdAvailability,
    },
}

/// Cumulative statistics reported when a [`UserfaultfdPager`] shuts down.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FaultServiceStats {
    /// Total `UFFD_EVENT_PAGEFAULT` messages serviced.
    pub faults_serviced: u64,
    /// Total 4 KiB pages copied via `UFFDIO_COPY`.
    pub pages_copied: u64,
    /// Total bytes copied into faulted guest RAM mappings.
    pub bytes_copied: u64,
}

/// Probes whether this process can open and initialize a Linux `userfaultfd`.
#[must_use]
pub fn probe_userfaultfd() -> UserfaultfdAvailability {
    match open_userfaultfd() {
        Ok(_fd) => UserfaultfdAvailability::Available,
        Err(err) => match err.raw_os_error() {
            Some(libc::EPERM | libc::EACCES) => UserfaultfdAvailability::PermissionDenied,
            Some(errno) => UserfaultfdAvailability::Unsupported { errno },
            None => UserfaultfdAvailability::Unsupported { errno: libc::EIO },
        },
    }
}

/// Selects on-demand `userfaultfd` paging when available on the host kernel,
/// or falls back cleanly to eager paused-boundary restore when restricted.
#[must_use]
pub fn select_paused_restore_mode() -> PausedRestoreMode {
    match probe_userfaultfd() {
        UserfaultfdAvailability::Available => PausedRestoreMode::OnDemandUserfaultfd,
        availability => PausedRestoreMode::EagerFallback { availability },
    }
}

fn open_userfaultfd() -> io::Result<OwnedFd> {
    let flags = libc::O_CLOEXEC | libc::O_NONBLOCK | UFFD_USER_MODE_ONLY;
    // SAFETY: `SYS_userfaultfd` takes a single integer flags mask and returns a
    // new file descriptor or `-1` with `errno` set.
    let mut raw = unsafe { libc::syscall(libc::SYS_userfaultfd, flags) };
    if raw < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EINVAL) {
        // Older kernels without `UFFD_USER_MODE_ONLY` reject that bit with EINVAL.
        let fallback_flags = libc::O_CLOEXEC | libc::O_NONBLOCK;
        // SAFETY: same syscall contract without `UFFD_USER_MODE_ONLY`.
        raw = unsafe { libc::syscall(libc::SYS_userfaultfd, fallback_flags) };
    }
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw >= 0` is a freshly allocated, uniquely owned file descriptor.
    let fd = unsafe { OwnedFd::from_raw_fd(raw as libc::c_int) };

    let mut api = UffdioApi {
        api: UFFD_API,
        features: 0,
        ioctls: 0,
    };
    // SAFETY: `fd` is a live userfaultfd descriptor and `api` is a valid
    // mutable `UffdioApi` struct matching `<linux/userfaultfd.h>`.
    let rc = unsafe { libc::ioctl(fd.as_raw_fd(), UFFDIO_API_IOCTL, &mut api) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

/// RAII guard ensuring an anonymous `mmap` region is unmapped if any startup
/// step (such as `UFFDIO_REGISTER` or worker thread spawn) fails.
pub(super) struct MappedGuard {
    base: Option<NonNull<u8>>,
    total_bytes: usize,
}

impl MappedGuard {
    pub(super) const fn new(base: NonNull<u8>, total_bytes: usize) -> Self {
        Self {
            base: Some(base),
            total_bytes,
        }
    }

    pub(super) fn base_ptr(&self) -> *mut u8 {
        match self.base {
            Some(base) => base.as_ptr(),
            None => std::ptr::null_mut(),
        }
    }

    /// Disarms the guard and transfers ownership of the mapping pointer.
    pub(super) fn into_raw(mut self) -> Option<NonNull<u8>> {
        self.base.take()
    }
}

impl Drop for MappedGuard {
    fn drop(&mut self) {
        if let Some(base) = self.base.take() {
            // SAFETY: `base` and `self.total_bytes` came from a live `libc::mmap`
            // allocation that was not transferred to a `UserfaultfdPager`.
            let _ = unsafe { libc::munmap(base.as_ptr().cast::<libc::c_void>(), self.total_bytes) };
        }
    }
}

/// On-demand `userfaultfd` fault handler serving missing 4 KiB pages from a
/// durable backing file while charging each faulted page to [`MemoryBudget`].
pub struct UserfaultfdPager {
    base: NonNull<u8>,
    total_bytes: usize,
    page_count: usize,
    shutdown_fd: OwnedFd,
    worker: Option<JoinHandle<Result<FaultServiceStats, RamPagingError>>>,
}

// SAFETY: `UserfaultfdPager` owns its anonymous mapping and synchronizes
// shutdown via `shutdown_fd` + joining the worker thread before `munmap`.
unsafe impl Send for UserfaultfdPager {}

impl UserfaultfdPager {
    /// Creates an unpopulated anonymous mapping of `page_count * 4096` bytes
    /// registered with `UFFDIO_REGISTER_MODE_MISSING`, backed by `backing`,
    /// and starts the deterministic fault-servicing thread.
    ///
    /// # Errors
    ///
    /// Returns [`RamPagingError::UnsupportedHostPageSize`] if the host kernel
    /// page size is not 4 KiB, [`RamPagingError::UserfaultfdUnavailable`] when
    /// the kernel denies `userfaultfd`, or [`RamPagingError`] on mapping,
    /// registration, or thread spawn failure.
    pub fn start(
        page_count: usize,
        backing: File,
        budget: MemoryBudget,
    ) -> Result<Self, RamPagingError> {
        validate_host_page_size()?;
        if page_count == 0 {
            return Err(RamPagingError::InvalidSize);
        }
        let total_bytes = page_count
            .checked_mul(HOST_PAGE_SIZE)
            .ok_or(RamPagingError::InvalidSize)?;

        let uffd = open_userfaultfd().map_err(|source| match source.raw_os_error() {
            Some(libc::EPERM | libc::EACCES) => RamPagingError::UserfaultfdUnavailable {
                reason: "permission denied",
            },
            Some(libc::ENOSYS) => RamPagingError::UserfaultfdUnavailable {
                reason: "syscall unsupported",
            },
            _ => RamPagingError::UserfaultfdProtocol {
                operation: "userfaultfd",
                source,
            },
        })?;

        // SAFETY: `eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK)` creates a standalone
        // wakeup descriptor used solely to signal worker shutdown.
        let shutdown_raw = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        if shutdown_raw < 0 {
            return Err(RamPagingError::UserfaultfdProtocol {
                operation: "eventfd",
                source: io::Error::last_os_error(),
            });
        }
        // SAFETY: `shutdown_raw >= 0` is a freshly created owned fd.
        let shutdown_fd = unsafe { OwnedFd::from_raw_fd(shutdown_raw) };

        // SAFETY: `dup` creates an independent fd for the worker poll loop.
        let worker_shutdown_raw =
            unsafe { libc::fcntl(shutdown_fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
        if worker_shutdown_raw < 0 {
            return Err(RamPagingError::UserfaultfdProtocol {
                operation: "dup shutdown eventfd",
                source: io::Error::last_os_error(),
            });
        }
        // SAFETY: `worker_shutdown_raw >= 0` is a freshly duplicated owned fd.
        let worker_shutdown_fd = unsafe { OwnedFd::from_raw_fd(worker_shutdown_raw) };

        // SAFETY: `total_bytes` is nonzero and page-aligned; `MAP_PRIVATE | MAP_ANONYMOUS`
        // reserves an unpopulated address range to register with `userfaultfd`.
        let mapped = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                total_bytes,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if mapped == libc::MAP_FAILED {
            return Err(RamPagingError::MmapFailed {
                source: io::Error::last_os_error(),
            });
        }
        let raw_base =
            NonNull::new(mapped.cast::<u8>()).ok_or_else(|| RamPagingError::MmapFailed {
                source: io::Error::other("mmap returned null pointer"),
            })?;
        let mapped_guard = MappedGuard::new(raw_base, total_bytes);

        let mut register = UffdioRegister {
            range: UffdioRange {
                start: mapped_guard.base_ptr() as u64,
                len: total_bytes as u64,
            },
            mode: UFFDIO_REGISTER_MODE_MISSING,
            ioctls: 0,
        };
        // SAFETY: `uffd` is initialized via `UFFDIO_API`, and `register.range`
        // exactly matches the live page-aligned anonymous mapping.
        let rc = unsafe { libc::ioctl(uffd.as_raw_fd(), UFFDIO_REGISTER_IOCTL, &mut register) };
        if rc < 0 {
            return Err(RamPagingError::UserfaultfdProtocol {
                operation: "UFFDIO_REGISTER",
                source: io::Error::last_os_error(),
            });
        }

        let base_addr = mapped_guard.base_ptr() as u64;
        let worker = thread::Builder::new()
            .name(String::from("crucible-uffd-pager"))
            .spawn(move || {
                run_fault_loop(
                    uffd,
                    worker_shutdown_fd,
                    base_addr,
                    total_bytes as u64,
                    backing,
                    budget,
                )
            })
            .map_err(|source| RamPagingError::Io {
                operation: "spawn userfaultfd pager thread",
                source,
            })?;

        let base = mapped_guard
            .into_raw()
            .ok_or_else(|| RamPagingError::MmapFailed {
                source: io::Error::other("mapped guard unexpectedly empty"),
            })?;
        Ok(Self {
            base,
            total_bytes,
            page_count,
            shutdown_fd,
            worker: Some(worker),
        })
    }

    /// Reads 4 KiB from `page_index`, triggering a real kernel page fault on
    /// first access that is resolved on demand by the `userfaultfd` worker.
    ///
    /// # Errors
    ///
    /// Returns [`RamPagingError::OutOfRange`] when `page_index >= page_count`.
    pub fn read_page(&self, page_index: usize) -> Result<[u8; HOST_PAGE_SIZE], RamPagingError> {
        let _ = checked_page_end(page_index, 1, self.page_count)?;
        let byte_offset = page_index * HOST_PAGE_SIZE;
        let mut out = [0_u8; HOST_PAGE_SIZE];
        // SAFETY: `byte_offset + HOST_PAGE_SIZE <= self.total_bytes`; reading
        // an unmapped page traps into the kernel and blocks until `run_fault_loop`
        // resolves it via `UFFDIO_COPY`.
        unsafe {
            let src = self.base.as_ptr().add(byte_offset);
            std::ptr::copy_nonoverlapping(src, out.as_mut_ptr(), HOST_PAGE_SIZE);
        }
        Ok(out)
    }

    /// Signals the `userfaultfd` worker thread to exit, joins it, and returns
    /// cumulative fault-servicing statistics.
    ///
    /// # Errors
    ///
    /// Returns any error encountered by the pager thread.
    pub fn shutdown(mut self) -> Result<FaultServiceStats, RamPagingError> {
        self.signal_shutdown();
        match self.worker.take() {
            Some(handle) => handle.join().map_err(|_| RamPagingError::PagerClosed)?,
            None => Ok(FaultServiceStats::default()),
        }
    }

    fn signal_shutdown(&self) {
        let increment = 1_u64;
        // SAFETY: writing an 8-byte `u64` to an eventfd wakes `poll`.
        let _ = unsafe {
            libc::write(
                self.shutdown_fd.as_raw_fd(),
                (&increment as *const u64).cast::<libc::c_void>(),
                std::mem::size_of::<u64>(),
            )
        };
    }
}

impl Drop for UserfaultfdPager {
    fn drop(&mut self) {
        self.signal_shutdown();
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
        // SAFETY: the worker thread has exited, so no `UFFDIO_COPY` can race
        // with `munmap` on this owned mapping.
        let _ =
            unsafe { libc::munmap(self.base.as_ptr().cast::<libc::c_void>(), self.total_bytes) };
    }
}

fn run_fault_loop(
    uffd: OwnedFd,
    shutdown_fd: OwnedFd,
    base_addr: u64,
    total_bytes: u64,
    backing: File,
    budget: MemoryBudget,
) -> Result<FaultServiceStats, RamPagingError> {
    let mut stats = FaultServiceStats::default();
    let mut permit: MemoryBudgetPermit = budget.try_acquire(0)?;
    let mut page_buf = [0_u8; HOST_PAGE_SIZE];
    let mut poll_fds = [
        libc::pollfd {
            fd: uffd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: shutdown_fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
    ];

    loop {
        poll_fds[0].revents = 0;
        poll_fds[1].revents = 0;
        // SAFETY: `poll_fds` contains two valid live fds and length 2.
        let ready = unsafe { libc::poll(poll_fds.as_mut_ptr(), 2, -1) };
        if ready < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(RamPagingError::UserfaultfdProtocol {
                operation: "poll",
                source: err,
            });
        }
        if (poll_fds[1].revents & libc::POLLIN) != 0 {
            break;
        }
        if (poll_fds[0].revents & libc::POLLIN) == 0 {
            continue;
        }

        let mut msg = UffdMsg {
            event: 0,
            reserved1: 0,
            reserved2: 0,
            reserved3: 0,
            arg: [0; 3],
        };
        // SAFETY: reading exactly `size_of::<UffdMsg>()` bytes into `msg` from
        // a readable userfaultfd.
        let nread = unsafe {
            libc::read(
                uffd.as_raw_fd(),
                (&mut msg as *mut UffdMsg).cast::<libc::c_void>(),
                std::mem::size_of::<UffdMsg>(),
            )
        };
        if nread < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock || err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(RamPagingError::UserfaultfdProtocol {
                operation: "read uffd_msg",
                source: err,
            });
        }
        if (nread as usize) != std::mem::size_of::<UffdMsg>() {
            continue;
        }
        if msg.event != UFFD_EVENT_PAGEFAULT {
            continue;
        }

        // In Linux `uffd_msg.arg.pagefault`, `arg[0]` is `flags` and `arg[1]` is `address`.
        let fault_addr = msg.arg[1] & !((HOST_PAGE_SIZE as u64) - 1);
        if fault_addr < base_addr || fault_addr >= base_addr.saturating_add(total_bytes) {
            return Err(RamPagingError::UserfaultfdProtocol {
                operation: "validate fault address",
                source: io::Error::new(
                    io::ErrorKind::InvalidData,
                    "page fault address outside registered range",
                ),
            });
        }
        let file_offset = fault_addr - base_addr;

        // Reserve resident host RAM in our single growable permit before resolving the fault.
        permit.grow(HOST_PAGE_SIZE as u64)?;
        if let Err(err) = read_exact_at(&backing, &mut page_buf, file_offset) {
            let _ = permit.shrink(HOST_PAGE_SIZE as u64);
            return Err(err);
        }

        let copied = loop {
            let mut copy = UffdioCopy {
                dst: fault_addr,
                src: page_buf.as_ptr() as u64,
                len: HOST_PAGE_SIZE as u64,
                mode: 0,
                copy: 0,
            };
            // SAFETY: `fault_addr` is page-aligned within the registered range,
            // `page_buf` is valid for `HOST_PAGE_SIZE` bytes, and `uffd` is live.
            let rc = unsafe { libc::ioctl(uffd.as_raw_fd(), UFFDIO_COPY_IOCTL, &mut copy) };
            if rc >= 0 {
                break true;
            }
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                // `EEXIST` means another thread resolved the same page concurrently.
                Some(libc::EEXIST) => break false,
                // Transient `mmap_lock` / concurrent VMA contention; retry rather than
                // exiting the worker thread and triggering SIGBUS in faulting threads.
                Some(libc::EAGAIN | libc::EINTR) => {
                    if is_shutdown_signaled(&shutdown_fd) {
                        let _ = permit.shrink(HOST_PAGE_SIZE as u64);
                        return Ok(stats);
                    }
                    thread::yield_now();
                }
                _ => {
                    let _ = permit.shrink(HOST_PAGE_SIZE as u64);
                    return Err(RamPagingError::UserfaultfdProtocol {
                        operation: "UFFDIO_COPY",
                        source: err,
                    });
                }
            }
        };

        if !copied {
            let _ = permit.shrink(HOST_PAGE_SIZE as u64);
            continue;
        }

        stats.faults_serviced += 1;
        stats.pages_copied += 1;
        stats.bytes_copied += HOST_PAGE_SIZE as u64;
    }

    Ok(stats)
}

fn is_shutdown_signaled(shutdown_fd: &OwnedFd) -> bool {
    let mut pfd = libc::pollfd {
        fd: shutdown_fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: `pfd` points to a single valid `pollfd` for the live `shutdown_fd`.
    let ready = unsafe { libc::poll(&mut pfd, 1, 0) };
    ready > 0 && (pfd.revents & libc::POLLIN) != 0
}
