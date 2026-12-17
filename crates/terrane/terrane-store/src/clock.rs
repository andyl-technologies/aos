//! Explicit suspend-aware monotonic and wall clocks plus non-reusable nonce sources.
//!
//! Terrane never calls `std::time::Instant::now` or `std::time::SystemTime::now`
//! directly. Production code reads Linux `CLOCK_BOOTTIME` (which keeps advancing
//! across OS suspend so commit windows and lease fencing cannot silently drift)
//! and `CLOCK_REALTIME` through [`SystemClock`], while tests inject [`ManualClock`].

use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(feature = "fs")]
use rustix::io::Errno;
#[cfg(feature = "fs")]
use rustix::rand::{GetRandomFlags, getrandom};
#[cfg(feature = "fs")]
use rustix::time::{ClockId, clock_gettime};
use terrane_format::keys::NONCE_BYTES;

use crate::error::StoreError;

/// Explicit clock abstraction providing both suspend-aware monotonic time
/// (`CLOCK_BOOTTIME`) and wall-clock time (`CLOCK_REALTIME`).
pub trait Clock: Send + Sync {
    /// Returns the current suspend-aware monotonic time in whole seconds
    /// (`CLOCK_BOOTTIME` on Linux).
    fn boottime_secs(&self) -> u64;

    /// Returns the current wall-clock Unix time in whole seconds
    /// (`CLOCK_REALTIME`).
    fn realtime_secs(&self) -> u64;
}

/// Production [`Clock`] backed by Linux `clock_gettime(ClockId::Boottime)` and
/// `clock_gettime(ClockId::Realtime)`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl SystemClock {
    /// Creates a new [`SystemClock`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl Clock for SystemClock {
    #[cfg_attr(not(feature = "fs"), allow(clippy::disallowed_methods))]
    fn boottime_secs(&self) -> u64 {
        #[cfg(feature = "fs")]
        {
            let ts = clock_gettime(ClockId::Boottime);
            u64::try_from(ts.tv_sec).unwrap_or(0)
        }
        // Fallback monotonic clock when the `fs` (`rustix`) feature is disabled.
        #[cfg(not(feature = "fs"))]
        {
            static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
            START
                .get_or_init(std::time::Instant::now)
                .elapsed()
                .as_secs()
        }
    }

    #[cfg_attr(not(feature = "fs"), allow(clippy::disallowed_methods))]
    fn realtime_secs(&self) -> u64 {
        #[cfg(feature = "fs")]
        {
            let ts = clock_gettime(ClockId::Realtime);
            u64::try_from(ts.tv_sec).unwrap_or(0)
        }
        // Fallback wall clock when the `fs` (`rustix`) feature is disabled.
        #[cfg(not(feature = "fs"))]
        {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs())
        }
    }
}

/// Deterministic controllable [`Clock`] for unit and integration tests.
///
/// Allows advancing `boottime` and `realtime` independently (for example, to
/// simulate OS suspend or wall-clock skew).
#[derive(Debug)]
pub struct ManualClock {
    boottime: AtomicU64,
    realtime: AtomicU64,
}

impl ManualClock {
    /// Creates a manual clock initialized to `(boottime, realtime)` in seconds.
    #[must_use]
    pub const fn new(boottime: u64, realtime: u64) -> Self {
        Self {
            boottime: AtomicU64::new(boottime),
            realtime: AtomicU64::new(realtime),
        }
    }

    /// Advances both `boottime` and `realtime` by `secs` seconds.
    pub fn advance(&self, secs: u64) {
        self.boottime.fetch_add(secs, Ordering::SeqCst);
        self.realtime.fetch_add(secs, Ordering::SeqCst);
    }

    /// Advances only `boottime` by `secs` seconds (simulating suspend or clock drift).
    pub fn advance_boottime(&self, secs: u64) {
        self.boottime.fetch_add(secs, Ordering::SeqCst);
    }

    /// Advances only `realtime` by `secs` seconds.
    pub fn advance_realtime(&self, secs: u64) {
        self.realtime.fetch_add(secs, Ordering::SeqCst);
    }

    /// Sets `boottime` directly to `secs`.
    pub fn set_boottime(&self, secs: u64) {
        self.boottime.store(secs, Ordering::SeqCst);
    }

    /// Sets `realtime` directly to `secs`.
    pub fn set_realtime(&self, secs: u64) {
        self.realtime.store(secs, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn boottime_secs(&self) -> u64 {
        self.boottime.load(Ordering::SeqCst)
    }

    fn realtime_secs(&self) -> u64 {
        self.realtime.load(Ordering::SeqCst)
    }
}

/// Source of 128-bit single-use nonces for `PROBE/<nonce>`, pack upload keys,
/// temporary staging files, and HTTP proof-of-possession envelopes.
pub trait NonceSource: Send + Sync {
    /// Generates a fresh 16-byte nonce.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Entropy`] if the underlying entropy source fails.
    fn next_nonce(&self) -> Result<[u8; NONCE_BYTES], StoreError>;
}

/// Production [`NonceSource`] backed by the Linux `getrandom(2)` syscall.
#[derive(Debug, Default, Clone, Copy)]
pub struct OsNonceSource;

impl OsNonceSource {
    /// Creates a new [`OsNonceSource`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl NonceSource for OsNonceSource {
    fn next_nonce(&self) -> Result<[u8; NONCE_BYTES], StoreError> {
        let mut buf = [0u8; NONCE_BYTES];

        #[cfg(feature = "fs")]
        {
            let mut filled = 0usize;
            while filled < NONCE_BYTES {
                match getrandom(&mut buf[filled..], GetRandomFlags::empty()) {
                    Ok(0) => {
                        return Err(StoreError::Entropy {
                            message: "getrandom returned 0 bytes".to_owned(),
                        });
                    }
                    Ok(n) => {
                        filled = filled.saturating_add(n);
                    }
                    Err(Errno::INTR) => continue,
                    Err(errno) => {
                        return Err(StoreError::Entropy {
                            message: format!(
                                "getrandom failed with errno {}",
                                errno.raw_os_error()
                            ),
                        });
                    }
                }
            }
        }

        #[cfg(not(feature = "fs"))]
        {
            use std::io::Read as _;
            let mut file =
                std::fs::File::open("/dev/urandom").map_err(|err| StoreError::Entropy {
                    message: format!("open /dev/urandom failed: {err}"),
                })?;
            file.read_exact(&mut buf)
                .map_err(|err| StoreError::Entropy {
                    message: format!("read /dev/urandom failed: {err}"),
                })?;
        }

        Ok(buf)
    }
}

/// Deterministic counter-based [`NonceSource`] for tests.
#[derive(Debug)]
pub struct CounterNonceSource {
    prefix: [u8; 8],
    next: AtomicU64,
}

impl CounterNonceSource {
    /// Creates a counter source starting at `start` with the given 8-byte prefix.
    #[must_use]
    pub const fn new(prefix: [u8; 8], start: u64) -> Self {
        Self {
            prefix,
            next: AtomicU64::new(start),
        }
    }
}

impl Default for CounterNonceSource {
    fn default() -> Self {
        Self::new(*b"terrane!", 1)
    }
}

impl NonceSource for CounterNonceSource {
    fn next_nonce(&self) -> Result<[u8; NONCE_BYTES], StoreError> {
        let seq = self.next.fetch_add(1, Ordering::SeqCst);
        let mut out = [0u8; NONCE_BYTES];
        out[..8].copy_from_slice(&self.prefix);
        out[8..].copy_from_slice(&seq.to_be_bytes());
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_clock_and_os_nonce_work() {
        let clock = SystemClock::new();
        assert!(clock.realtime_secs() > 1_000_000_000);
        let _ = clock.boottime_secs();

        let nonces = OsNonceSource::new();
        let Ok(n1) = nonces.next_nonce() else {
            panic!("os nonce 1");
        };
        let Ok(n2) = nonces.next_nonce() else {
            panic!("os nonce 2");
        };
        assert_ne!(n1, n2);
    }

    #[test]
    fn manual_clock_tracks_boottime_and_realtime_independently() {
        let clock = ManualClock::new(100, 1_700_000_000);
        clock.advance_boottime(50);
        assert_eq!(clock.boottime_secs(), 150);
        assert_eq!(clock.realtime_secs(), 1_700_000_000);

        clock.advance(25);
        assert_eq!(clock.boottime_secs(), 175);
        assert_eq!(clock.realtime_secs(), 1_700_000_025);
    }
}
