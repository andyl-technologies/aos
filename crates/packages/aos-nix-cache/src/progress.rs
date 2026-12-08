//! Presentation-neutral progress and diagnostic reporting for binary cache operations.
//!
//! `aos-nix-cache` does not depend on terminal UI crates. Callers supply a
//! [`CacheReporter`] implementation (for example, an adapter over a CLI
//! printer, structured logger, or [`NoopCacheReporter`] in tests and services).

use std::fmt::Write as _;

/// Handle for tracking completion of a known number of cache items.
pub trait ItemCounter: Send + Sync {
    /// Advances the counter by `delta` completed items.
    fn inc(&self, delta: u64);

    /// Finalizes and clears the progress display.
    fn finish_and_clear(&self);
}

/// Presentation-neutral sink for binary cache status, warnings, tables, and
/// item-level progress bars.
pub trait CacheReporter: Send + Sync {
    /// Emits a section or table header line.
    fn header(&self, message: &str);

    /// Emits an informational status message.
    fn info(&self, message: &str);

    /// Emits a completion/success summary message.
    fn success(&self, message: &str);

    /// Emits a non-fatal warning message.
    fn warning(&self, message: &str);

    /// Emits an unprefixed data line (for example a dry-run item or table row).
    fn plain(&self, message: &str);

    /// Starts a bounded item counter for `total` units of work.
    fn items(&self, label: &str, total: u64) -> Box<dyn ItemCounter>;
}

/// No-op [`ItemCounter`] used by [`NoopCacheReporter`].
struct NoopItemCounter;

impl ItemCounter for NoopItemCounter {
    fn inc(&self, _delta: u64) {}

    fn finish_and_clear(&self) {}
}

/// Silent [`CacheReporter`] that discards all messages and progress events.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopCacheReporter;

impl CacheReporter for NoopCacheReporter {
    fn header(&self, _message: &str) {}

    fn info(&self, _message: &str) {}

    fn success(&self, _message: &str) {}

    fn warning(&self, _message: &str) {}

    fn plain(&self, _message: &str) {}

    fn items(&self, _label: &str, _total: u64) -> Box<dyn ItemCounter> {
        Box::new(NoopItemCounter)
    }
}

/// Formats a byte count into a compact human-readable IEC string (`B`, `KiB`,
/// `MiB`, `GiB`, `TiB`) using exact integer arithmetic.
#[must_use]
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];

    if bytes < 1024 {
        return format!("{bytes} B");
    }

    let mut unit_index = 0usize;
    let mut scaled_tenths = bytes.saturating_mul(10);
    while scaled_tenths >= 1024 * 10 && unit_index + 1 < UNITS.len() {
        scaled_tenths /= 1024;
        unit_index += 1;
    }

    let whole = scaled_tenths / 10;
    let tenths = scaled_tenths % 10;
    let mut out = String::new();
    let _ = write!(&mut out, "{whole}.{tenths} {}", UNITS[unit_index]);
    out
}

#[cfg(test)]
mod tests {
    use super::format_bytes;

    #[test]
    fn format_bytes_renders_expected_units() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1024), "1.0 KiB");
        assert_eq!(format_bytes(1536), "1.5 KiB");
        assert_eq!(format_bytes(1024 * 1024), "1.0 MiB");
        assert_eq!(format_bytes(2 * 1024 * 1024 * 1024), "2.0 GiB");
    }
}
