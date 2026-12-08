//! Pure-Rust ISO 8601 / RFC 3339 UTC timestamp formatting and parsing.
//!
//! Uses Howard Hinnant's proleptic Gregorian calendar algorithms to avoid an
//! external datetime dependency while remaining strictly portable across native
//! and WebAssembly targets.

use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Result, bail};

const SECS_PER_DAY: i64 = 86_400;

/// Returns the current Unix time in seconds, or zero if the system clock
/// precedes the Unix epoch.
#[must_use]
#[allow(clippy::disallowed_methods)]
pub fn unix_now_secs() -> u64 {
    // Explicit host wall-clock helper for non-Crucible metadata/logging paths.
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Formats non-negative Unix seconds as an RFC 3339 / ISO 8601 UTC timestamp
/// (`YYYY-MM-DDTHH:MM:SSZ`).
#[must_use]
pub fn format_iso8601_utc(secs: u64) -> String {
    let days = secs / 86_400;
    let time_of_day = secs % 86_400;
    let hours = time_of_day / 3_600;
    let minutes = (time_of_day % 3_600) / 60;
    let seconds = time_of_day % 60;
    let (year, month, day) = civil_from_days_u64(days);
    format!("{year:04}-{month:02}-{day:02}T{hours:02}:{minutes:02}:{seconds:02}Z")
}

/// Formats signed Unix seconds as an RFC 3339 / ISO 8601 UTC timestamp
/// (`YYYY-MM-DDTHH:MM:SSZ`), supporting timestamps before the Unix epoch via
/// Euclidean division.
#[must_use]
pub fn format_iso8601_utc_signed(epoch_secs: i64) -> String {
    let days = epoch_secs.div_euclid(SECS_PER_DAY);
    let time_of_day = epoch_secs.rem_euclid(SECS_PER_DAY) as u32;
    let hours = time_of_day / 3_600;
    let minutes = (time_of_day % 3_600) / 60;
    let seconds = time_of_day % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hours:02}:{minutes:02}:{seconds:02}Z")
}

/// Parses an exact `YYYY-MM-DDTHH:MM:SSZ` UTC timestamp into Unix seconds.
///
/// Validates calendar bounds including leap years and rejects pre-1970 dates,
/// leap seconds, subsecond fractions, non-UTC offsets, and non-ASCII input.
///
/// # Errors
///
/// Returns an error when `input` does not match `YYYY-MM-DDTHH:MM:SSZ` or
/// represents an out-of-range calendar date or time.
pub fn parse_iso8601_utc_secs(input: &str) -> Result<u64> {
    let bytes = input.as_bytes();
    if bytes.len() != 20
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
        || bytes[19] != b'Z'
    {
        bail!("invalid ISO-8601 UTC timestamp '{input}'");
    }

    let year = parse_ascii_digits(&bytes[0..4], input)?;
    let month = parse_ascii_digits(&bytes[5..7], input)?;
    let day = parse_ascii_digits(&bytes[8..10], input)?;
    let hour = parse_ascii_digits(&bytes[11..13], input)?;
    let minute = parse_ascii_digits(&bytes[14..16], input)?;
    let second = parse_ascii_digits(&bytes[17..19], input)?;

    if year < 1970 || !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 59 {
        bail!("out-of-range ISO-8601 UTC timestamp '{input}'");
    }
    let max_day = u64::from(days_in_month(year as i64, month as u32));
    if day < 1 || day > max_day {
        bail!("out-of-range calendar day in ISO-8601 UTC timestamp '{input}'");
    }

    let days = days_from_civil(year as i64, month as u32, day as u32);
    let days_u64 = u64::try_from(days)
        .map_err(|_| anyhow::anyhow!("pre-epoch ISO-8601 UTC timestamp '{input}'"))?;
    Ok(days_u64 * 86_400 + hour * 3_600 + minute * 60 + second)
}

fn parse_ascii_digits(slice: &[u8], full: &str) -> Result<u64> {
    let mut value = 0_u64;
    for &byte in slice {
        if !byte.is_ascii_digit() {
            bail!("invalid digit in ISO-8601 UTC timestamp '{full}'");
        }
        value = value * 10 + u64::from(byte - b'0');
    }
    Ok(value)
}

const fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

/// Returns the number of calendar days in `month` (`1..=12`) of proleptic
/// Gregorian `year`, or `0` for an out-of-range month.
#[must_use]
pub const fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Converts signed days since the Unix epoch (`1970-01-01`) to proleptic
/// Gregorian `(year, month, day)`.
#[must_use]
pub fn civil_from_days(days: i64) -> (i32, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u32;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = i64::from(yoe) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year as i32, m, d)
}

/// Converts non-negative days since Unix epoch to Gregorian `(year, month, day)`.
fn civil_from_days_u64(days: u64) -> (u64, u64, u64) {
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m, d)
}

/// Converts proleptic Gregorian `(year, month, day)` to signed days since the
/// Unix epoch (`1970-01-01`).
#[must_use]
pub fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u32;
    let m_adj = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * m_adj + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + i64::from(doe) - 719_468
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn format_and_parse_roundtrip_epoch_and_leap_day() {
        assert_eq!(format_iso8601_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(parse_iso8601_utc_secs("1970-01-01T00:00:00Z").unwrap(), 0);

        let leap_day = parse_iso8601_utc_secs("2024-02-29T12:34:56Z").unwrap();
        assert_eq!(format_iso8601_utc(leap_day), "2024-02-29T12:34:56Z");
        assert_eq!(
            format_iso8601_utc_signed(leap_day as i64),
            "2024-02-29T12:34:56Z"
        );
    }

    #[test]
    fn signed_formatter_handles_pre_epoch_timestamps() {
        assert_eq!(format_iso8601_utc_signed(-1), "1969-12-31T23:59:59Z");
        assert_eq!(format_iso8601_utc_signed(-86_400), "1969-12-31T00:00:00Z");
    }

    #[test]
    fn parser_rejects_malformed_and_non_ascii_without_panicking() {
        for invalid in [
            "",
            "2023-02-29T00:00:00Z", // non-leap year
            "1969-12-31T23:59:59Z", // pre-epoch
            "2024-13-01T00:00:00Z",
            "2024-01-32T00:00:00Z",
            "2024-01-01T24:00:00Z",
            "2024-01-01T00:60:00Z",
            "2024-01-01T00:00:60Z",
            "2024-01-01 00:00:00Z",
            "éééé-01-01T00:00:00Z", // 20 bytes? multi-byte UTF-8 boundary check
            "202é-01-01T00:00:00Z",
            "éééééééééé", // 20 UTF-8 bytes, non-ASCII
        ] {
            assert!(
                parse_iso8601_utc_secs(invalid).is_err(),
                "expected {invalid:?} to fail"
            );
        }
    }
}
