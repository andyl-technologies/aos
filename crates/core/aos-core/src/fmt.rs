//! Pure integer byte-size, duration, and coarse-age formatting and parsing.
//!
//! All functions in this module use exact integer arithmetic without floating
//! point and perform no I/O, making them portable across native and WebAssembly
//! targets.

use std::time::Duration;

use thiserror::Error;

const KIB: u128 = 1024;
const MIB: u128 = 1024 * KIB;
const GIB: u128 = 1024 * MIB;
const TIB: u128 = 1024 * GIB;

const KB: u128 = 1_000;
const MB: u128 = 1_000_000;
const GB: u128 = 1_000_000_000;
const TB: u128 = 1_000_000_000_000;

/// Suffix grammar and base-unit rules accepted by [`parse_bytes`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SizeUnitPolicy {
    /// Accepts case-insensitive decimal SI suffixes (`K`/`KB`, `M`/`MB`,
    /// `G`/`GB`, `T`/`TB` as powers of 1000), binary IEC suffixes (`KiB`,
    /// `MiB`, `GiB`, `TiB` as powers of 1024), bare `B` or no suffix, optional
    /// whitespace, and decimal fractional values.
    SiAndIec,
    /// Accepts case-insensitive byte suffixes (`B`, `K`/`KB`/`KiB`,
    /// `M`/`MB`/`MiB`, `G`/`GB`/`GiB`, `T`/`TB`/`TiB`) where all scaled units
    /// are powers of 1024, optional whitespace, and decimal fractional values.
    BinaryAll,
    /// Accepts strict `systemd-repart`-style integer byte counts with optional
    /// uppercase binary single-letter suffixes (`B`, `K`, `M`, `G`, `T`).
    /// Rejects whitespace, lowercase suffixes, multi-letter suffixes, and
    /// fractional values.
    SystemdBinary,
}

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
enum SizeParseErrorKind {
    #[error("size value must not be empty")]
    Empty,
    #[error("invalid numeric size value")]
    InvalidNumber,
    #[error("unsupported size unit suffix")]
    UnsupportedUnit,
    #[error("byte size overflows u64")]
    Overflow,
}

/// Reports why a human-readable byte size string could not be parsed.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
#[error("{0}")]
pub struct SizeParseError(SizeParseErrorKind);

impl SizeParseError {
    const fn new(kind: SizeParseErrorKind) -> Self {
        Self(kind)
    }
}

/// Formats a byte count using binary IEC units (`B`, `KiB`, `MiB`, `GiB`,
/// `TiB`, `PiB`) with one decimal place and exact half-up integer rounding.
///
/// Values that round up to `1024.0` of a unit are promoted cleanly to `1.0` of
/// the next unit (for example, `1023.96 KiB` formats as `"1.0 MiB"`).
#[must_use]
pub fn format_bytes_iec(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];

    if bytes < 1024 {
        return format!("{bytes} B");
    }

    let bytes128 = u128::from(bytes);
    let mut divisor: u128 = 1024;
    let mut unit = 1;
    while unit + 1 < UNITS.len() && bytes128 >= divisor * 1024 {
        divisor *= 1024;
        unit += 1;
    }

    let mut scaled_tenths = (bytes128 * 10 + divisor / 2) / divisor;
    if scaled_tenths >= 10_240 && unit + 1 < UNITS.len() {
        divisor *= 1024;
        unit += 1;
        scaled_tenths = (bytes128 * 10 + divisor / 2) / divisor;
    }

    let whole = scaled_tenths / 10;
    let tenths = scaled_tenths % 10;
    format!("{whole}.{tenths} {}", UNITS[unit])
}

/// Formats a signed byte count using [`format_bytes_iec`], clamping negative
/// values to zero.
#[must_use]
pub fn format_bytes_iec_signed(bytes: i64) -> String {
    format_bytes_iec(u64::try_from(bytes).unwrap_or(0))
}

/// Parses a human-readable byte count according to `policy` using exact
/// fixed-point `u128` arithmetic.
///
/// For policies that accept fractional values (`SiAndIec` and `BinaryAll`),
/// sub-byte remainders are truncated toward zero.
///
/// # Errors
///
/// Returns [`SizeParseError`] when `input` is empty, malformed for the chosen
/// policy, uses an unsupported suffix, or exceeds `u64::MAX`.
pub fn parse_bytes(input: &str, policy: SizeUnitPolicy) -> Result<u64, SizeParseError> {
    match policy {
        SizeUnitPolicy::SystemdBinary => parse_systemd_binary(input),
        SizeUnitPolicy::SiAndIec | SizeUnitPolicy::BinaryAll => parse_flexible_bytes(input, policy),
    }
}

fn parse_systemd_binary(input: &str) -> Result<u64, SizeParseError> {
    if input.is_empty() {
        return Err(SizeParseError::new(SizeParseErrorKind::Empty));
    }

    let digits_end = input.bytes().take_while(u8::is_ascii_digit).count();
    if digits_end == 0 {
        return Err(SizeParseError::new(SizeParseErrorKind::InvalidNumber));
    }

    let (number_str, suffix) = input.split_at(digits_end);
    let number: u64 = number_str
        .parse()
        .map_err(|_| SizeParseError::new(SizeParseErrorKind::Overflow))?;
    let multiplier: u64 = match suffix {
        "" | "B" => 1,
        "K" => 1 << 10,
        "M" => 1 << 20,
        "G" => 1 << 30,
        "T" => 1 << 40,
        _ => return Err(SizeParseError::new(SizeParseErrorKind::UnsupportedUnit)),
    };

    number
        .checked_mul(multiplier)
        .ok_or_else(|| SizeParseError::new(SizeParseErrorKind::Overflow))
}

fn parse_flexible_bytes(input: &str, policy: SizeUnitPolicy) -> Result<u64, SizeParseError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(SizeParseError::new(SizeParseErrorKind::Empty));
    }

    let number_end = trimmed
        .find(|ch: char| !ch.is_ascii_digit() && ch != '.')
        .unwrap_or(trimmed.len());
    let (number_str, suffix_str) = trimmed.split_at(number_end);

    let multiplier = match (policy, suffix_str.trim().to_ascii_lowercase().as_str()) {
        (_, "" | "b") => 1,
        (SizeUnitPolicy::SiAndIec, "k" | "kb") => KB,
        (SizeUnitPolicy::SiAndIec, "m" | "mb") => MB,
        (SizeUnitPolicy::SiAndIec, "g" | "gb") => GB,
        (SizeUnitPolicy::SiAndIec, "t" | "tb") => TB,
        (SizeUnitPolicy::SiAndIec, "kib") | (SizeUnitPolicy::BinaryAll, "k" | "kb" | "kib") => KIB,
        (SizeUnitPolicy::SiAndIec, "mib") | (SizeUnitPolicy::BinaryAll, "m" | "mb" | "mib") => MIB,
        (SizeUnitPolicy::SiAndIec, "gib") | (SizeUnitPolicy::BinaryAll, "g" | "gb" | "gib") => GIB,
        (SizeUnitPolicy::SiAndIec, "tib") | (SizeUnitPolicy::BinaryAll, "t" | "tb" | "tib") => TIB,
        _ => return Err(SizeParseError::new(SizeParseErrorKind::UnsupportedUnit)),
    };

    let (whole_str, frac_str) = match number_str.split_once('.') {
        Some((whole, frac)) if !frac.contains('.') => (whole, frac),
        Some(_) => return Err(SizeParseError::new(SizeParseErrorKind::InvalidNumber)),
        None => (number_str, ""),
    };
    if whole_str.is_empty() && frac_str.is_empty() {
        return Err(SizeParseError::new(SizeParseErrorKind::InvalidNumber));
    }

    let whole: u128 = if whole_str.is_empty() {
        0
    } else {
        whole_str
            .parse()
            .map_err(|_| SizeParseError::new(SizeParseErrorKind::Overflow))?
    };
    let mut total = whole
        .checked_mul(multiplier)
        .ok_or_else(|| SizeParseError::new(SizeParseErrorKind::Overflow))?;

    if !frac_str.is_empty() {
        // Multiplier is at most TiB (< 2^41), so at most 18 fractional digits
        // can affect the whole-byte quotient while keeping frac * multiplier
        // safely within u128.
        let capped = &frac_str[..frac_str.len().min(18)];
        let frac: u128 = capped
            .parse()
            .map_err(|_| SizeParseError::new(SizeParseErrorKind::InvalidNumber))?;
        let denom = 10_u128.pow(
            u32::try_from(capped.len())
                .map_err(|_| SizeParseError::new(SizeParseErrorKind::InvalidNumber))?,
        );
        let frac_bytes = frac
            .checked_mul(multiplier)
            .ok_or_else(|| SizeParseError::new(SizeParseErrorKind::Overflow))?
            / denom;
        total = total
            .checked_add(frac_bytes)
            .ok_or_else(|| SizeParseError::new(SizeParseErrorKind::Overflow))?;
    }

    u64::try_from(total).map_err(|_| SizeParseError::new(SizeParseErrorKind::Overflow))
}

/// Formats a [`Duration`] compactly: sub-second durations as `"{ms}ms"` and
/// durations of at least one second as `"{whole}.{tenths}s"` with integer
/// half-up rounding.
#[must_use]
pub fn format_duration_compact(duration: Duration) -> String {
    if duration < Duration::from_secs(1) {
        return format!("{}ms", duration.as_millis());
    }

    let total_tenths = u128::from(duration.as_secs()) * 10
        + u128::from(duration.subsec_nanos() + 50_000_000) / 100_000_000;
    let whole = total_tenths / 10;
    let tenths = total_tenths % 10;
    format!("{whole}.{tenths}s")
}

/// Formats an elapsed duration in seconds using the largest two coarse units
/// (`"{m}m"`, `"{h}h {m}m"`, or `"{d}d {h}h"`).
#[must_use]
pub fn format_age_coarse(seconds: u64) -> String {
    let days = seconds / 86_400;
    let hours = (seconds % 86_400) / 3_600;
    let minutes = (seconds % 3_600) / 60;
    match (days, hours, minutes) {
        (0, 0, minutes) => format!("{minutes}m"),
        (0, hours, minutes) => format!("{hours}h {minutes}m"),
        (days, hours, _) => format!("{days}d {hours}h"),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn format_bytes_iec_covers_units_rounding_and_carry_promotion() {
        assert_eq!(format_bytes_iec(0), "0 B");
        assert_eq!(format_bytes_iec(512), "512 B");
        assert_eq!(format_bytes_iec(1023), "1023 B");
        assert_eq!(format_bytes_iec(1024), "1.0 KiB");
        assert_eq!(format_bytes_iec(1536), "1.5 KiB");
        assert_eq!(format_bytes_iec(2048), "2.0 KiB");
        assert_eq!(format_bytes_iec(1_048_576), "1.0 MiB");
        assert_eq!(format_bytes_iec(3_300_000), "3.1 MiB");
        assert_eq!(format_bytes_iec(14_893_056), "14.2 MiB");
        assert_eq!(format_bytes_iec(1_073_741_824), "1.0 GiB");
        assert_eq!(format_bytes_iec(2_147_483_648), "2.0 GiB");
        assert_eq!(format_bytes_iec(2_684_354_560), "2.5 GiB");
        assert_eq!(format_bytes_iec(1_u64 << 40), "1.0 TiB");
        assert_eq!(format_bytes_iec(1_u64 << 50), "1.0 PiB");

        // Carry promotion: 1023.96 KiB rounds to 1024.0 KiB and promotes to 1.0 MiB.
        assert_eq!(format_bytes_iec(1_048_535), "1.0 MiB");
        assert_eq!(format_bytes_iec(1_048_575), "1.0 MiB");
        // Just below the carry threshold stays at 1023.9 KiB.
        assert_eq!(format_bytes_iec(1_048_520), "1023.9 KiB");
        // Maximum u64 does not overflow.
        assert_eq!(format_bytes_iec(u64::MAX), "16384.0 PiB");
    }

    #[test]
    fn format_bytes_iec_signed_clamps_negative_values() {
        assert_eq!(format_bytes_iec_signed(-1), "0 B");
        assert_eq!(format_bytes_iec_signed(i64::MIN), "0 B");
        assert_eq!(format_bytes_iec_signed(0), "0 B");
        assert_eq!(format_bytes_iec_signed(1536), "1.5 KiB");
    }

    #[test]
    fn parse_bytes_si_and_iec_policy() {
        let p = SizeUnitPolicy::SiAndIec;
        assert_eq!(parse_bytes("500", p).unwrap(), 500);
        assert_eq!(parse_bytes("500B", p).unwrap(), 500);
        assert_eq!(parse_bytes("10KB", p).unwrap(), 10_000);
        assert_eq!(parse_bytes("100MB", p).unwrap(), 100_000_000);
        assert_eq!(parse_bytes("1.5MB", p).unwrap(), 1_500_000);
        assert_eq!(parse_bytes("1GB", p).unwrap(), 1_000_000_000);
        assert_eq!(parse_bytes("2TB", p).unwrap(), 2_000_000_000_000);
        assert_eq!(parse_bytes("1KiB", p).unwrap(), 1024);
        assert_eq!(parse_bytes("1.5 MiB", p).unwrap(), 1_572_864);
        assert_eq!(parse_bytes("1GiB", p).unwrap(), 1 << 30);
        assert_eq!(parse_bytes("1TiB", p).unwrap(), 1 << 40);
        assert_eq!(parse_bytes(".5KB", p).unwrap(), 500);

        for bad in [
            "",
            "   ",
            ".",
            "MB",
            "-5MB",
            "1.2.3MB",
            "10XB",
            "99999999999TiB",
        ] {
            assert!(parse_bytes(bad, p).is_err(), "{bad:?} should fail");
        }
    }

    #[test]
    fn parse_bytes_binary_all_policy() {
        let p = SizeUnitPolicy::BinaryAll;
        assert_eq!(parse_bytes("512", p).unwrap(), 512);
        assert_eq!(parse_bytes("4k", p).unwrap(), 4096);
        assert_eq!(parse_bytes("4KB", p).unwrap(), 4096);
        assert_eq!(parse_bytes("4KiB", p).unwrap(), 4096);
        assert_eq!(parse_bytes("1.5MB", p).unwrap(), 1_572_864);
        assert_eq!(parse_bytes("2GiB", p).unwrap(), 2 << 30);
        assert_eq!(parse_bytes("1TB", p).unwrap(), 1 << 40);

        for bad in ["", "MB", "-1K", "1.2.3G", "5PB", "99999999999T"] {
            assert!(parse_bytes(bad, p).is_err(), "{bad:?} should fail");
        }
    }

    #[test]
    fn parse_bytes_systemd_binary_policy() {
        let p = SizeUnitPolicy::SystemdBinary;
        assert_eq!(parse_bytes("512", p).unwrap(), 512);
        assert_eq!(parse_bytes("512B", p).unwrap(), 512);
        assert_eq!(parse_bytes("4K", p).unwrap(), 4096);
        assert_eq!(parse_bytes("2M", p).unwrap(), 2 << 20);
        assert_eq!(parse_bytes("2G", p).unwrap(), 2 << 30);
        assert_eq!(parse_bytes("1T", p).unwrap(), 1 << 40);

        for bad in ["", "G", "2 G", " 2G", "2g", "2GiB", "1.5G", "99999999999T"] {
            assert!(parse_bytes(bad, p).is_err(), "{bad:?} should fail");
        }
    }

    #[test]
    fn format_duration_compact_rounds_half_up() {
        assert_eq!(format_duration_compact(Duration::from_millis(0)), "0ms");
        assert_eq!(format_duration_compact(Duration::from_millis(42)), "42ms");
        assert_eq!(format_duration_compact(Duration::from_millis(999)), "999ms");
        assert_eq!(format_duration_compact(Duration::from_millis(1000)), "1.0s");
        assert_eq!(format_duration_compact(Duration::from_millis(1049)), "1.0s");
        assert_eq!(format_duration_compact(Duration::from_millis(1050)), "1.1s");
        assert_eq!(format_duration_compact(Duration::from_millis(1950)), "2.0s");
        assert_eq!(
            format_duration_compact(Duration::from_millis(12_340)),
            "12.3s"
        );
    }

    #[test]
    fn format_age_coarse_shows_top_two_units() {
        assert_eq!(format_age_coarse(0), "0m");
        assert_eq!(format_age_coarse(59), "0m");
        assert_eq!(format_age_coarse(12 * 60), "12m");
        assert_eq!(format_age_coarse(3 * 3600 + 4 * 60), "3h 4m");
        assert_eq!(format_age_coarse(2 * 86_400 + 5 * 3600 + 59 * 60), "2d 5h");
    }
}
