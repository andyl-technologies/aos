//! Pure-Rust ISO 8601 / RFC 3339 UTC timestamp formatting and parsing.
//!
//! Uses Howard Hinnant's proleptic Gregorian calendar algorithms to avoid an
//! external datetime dependency while remaining strictly portable across native
//! and WebAssembly targets.

use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Result, bail};
use thiserror::Error;

const SECS_PER_DAY: i64 = 86_400;

/// Reports why a UTC timestamp string could not be parsed.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum TimeError {
    /// The input did not match the expected timestamp grammar.
    #[error("invalid UTC timestamp format")]
    InvalidFormat,
    /// A calendar date or time-of-day field was outside valid bounds.
    #[error("out-of-range calendar date or time")]
    OutOfRange,
    /// The timestamp preceded the Unix epoch (`1970-01-01T00:00:00Z`).
    #[error("timestamp precedes the Unix epoch")]
    PreEpoch,
    /// The computed Unix second count overflowed `u64`.
    #[error("timestamp overflows u64 seconds")]
    Overflow,
}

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

/// Formats signed Unix seconds as a human-readable UTC timestamp
/// (`YYYY-MM-DD HH:MM:SS UTC`), supporting timestamps before the Unix epoch
/// via Euclidean division.
#[must_use]
pub fn format_utc_datetime(epoch_secs: i64) -> String {
    let days = epoch_secs.div_euclid(SECS_PER_DAY);
    let time_of_day = epoch_secs.rem_euclid(SECS_PER_DAY) as u32;
    let hours = time_of_day / 3_600;
    let minutes = (time_of_day % 3_600) / 60;
    let seconds = time_of_day % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02} {hours:02}:{minutes:02}:{seconds:02} UTC")
}

/// Formats Unix seconds as an AWS SigV4 basic ISO 8601 UTC timestamp
/// (`YYYYMMDDTHHMMSSZ`), clamping negative timestamps to the Unix epoch.
#[must_use]
pub fn format_amz_date_utc(secs: i64) -> String {
    let clamped = u64::try_from(secs).unwrap_or(0);
    let days = clamped / 86_400;
    let time_of_day = clamped % 86_400;
    let hours = time_of_day / 3_600;
    let minutes = (time_of_day % 3_600) / 60;
    let seconds = time_of_day % 60;
    let (year, month, day) = civil_from_days_u64(days);
    format!("{year:04}{month:02}{day:02}T{hours:02}{minutes:02}{seconds:02}Z")
}

/// Parses an exact AWS SigV4 basic ISO 8601 UTC timestamp (`YYYYMMDDTHHMMSSZ`)
/// into Unix seconds.
///
/// Validates calendar bounds including leap years and rejects pre-1970 dates,
/// leap seconds, and non-ASCII input.
///
/// # Errors
///
/// Returns [`TimeError`] when `input` does not match `YYYYMMDDTHHMMSSZ`, falls
/// outside valid calendar or time bounds, precedes `1970-01-01T00:00:00Z`, or
/// overflows `u64`.
pub fn parse_amz_date_utc_secs(input: &str) -> std::result::Result<u64, TimeError> {
    let bytes = input.as_bytes();
    if bytes.len() != 16 || bytes[8] != b'T' || bytes[15] != b'Z' {
        return Err(TimeError::InvalidFormat);
    }

    let year = parse_ascii_digits_checked(&bytes[0..4])?;
    let month = parse_ascii_digits_checked(&bytes[4..6])?;
    let day = parse_ascii_digits_checked(&bytes[6..8])?;
    let hour = parse_ascii_digits_checked(&bytes[9..11])?;
    let minute = parse_ascii_digits_checked(&bytes[11..13])?;
    let second = parse_ascii_digits_checked(&bytes[13..15])?;

    unix_secs_from_parts(year, month, day, hour, minute, second)
}

/// Parses an RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ` or
/// `YYYY-MM-DDTHH:MM:SS.<fraction>Z`) into whole Unix seconds, truncating any
/// subsecond fractional digits.
///
/// Requires an explicit uppercase `Z` UTC suffix and rejects numeric timezone
/// offsets, empty fractional parts, pre-1970 dates, leap seconds, and
/// non-ASCII input.
///
/// # Errors
///
/// Returns [`TimeError`] when `input` does not match RFC 3339 UTC, falls
/// outside valid calendar or time bounds, precedes `1970-01-01T00:00:00Z`, or
/// overflows `u64`.
pub fn parse_rfc3339_utc_secs(input: &str) -> std::result::Result<u64, TimeError> {
    let bytes = input.as_bytes();
    if bytes.len() < 20
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
        || bytes[bytes.len() - 1] != b'Z'
    {
        return Err(TimeError::InvalidFormat);
    }

    let fractional = &bytes[19..bytes.len() - 1];
    if !fractional.is_empty()
        && (fractional.len() < 2
            || fractional[0] != b'.'
            || !fractional[1..].iter().all(u8::is_ascii_digit))
    {
        return Err(TimeError::InvalidFormat);
    }

    let year = parse_ascii_digits_checked(&bytes[0..4])?;
    let month = parse_ascii_digits_checked(&bytes[5..7])?;
    let day = parse_ascii_digits_checked(&bytes[8..10])?;
    let hour = parse_ascii_digits_checked(&bytes[11..13])?;
    let minute = parse_ascii_digits_checked(&bytes[14..16])?;
    let second = parse_ascii_digits_checked(&bytes[17..19])?;

    unix_secs_from_parts(year, month, day, hour, minute, second)
}

/// Parses an RFC 3339 timestamp (`YYYY-MM-DDTHH:MM:SS(.frac)?(Z|z|±HH:MM)`)
/// into signed UTC Unix epoch seconds, truncating any subsecond fractional
/// digits.
///
/// Accepts uppercase or lowercase `T` and `Z`, optional fractional seconds,
/// and numeric timezone offsets (`+HH:MM` / `-HH:MM` in `-23:59..=+23:59`)
/// adjusted to UTC. Unlike [`parse_rfc3339_utc_secs`], pre-1970 timestamps are
/// permitted and returned as negative epoch seconds.
///
/// # Errors
///
/// Returns [`TimeError::InvalidFormat`] when `raw` does not match RFC 3339
/// syntax, [`TimeError::OutOfRange`] when calendar date, time-of-day, or
/// timezone offset fields are out of bounds, or [`TimeError::Overflow`] if the
/// resulting epoch second count overflows `i64`.
pub fn parse_rfc3339_secs(raw: &str) -> std::result::Result<i64, TimeError> {
    let bytes = raw.as_bytes();
    if bytes.len() < 20
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || !matches!(bytes[10], b'T' | b't')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return Err(TimeError::InvalidFormat);
    }

    let (fractional, offset_secs) = if matches!(bytes[bytes.len() - 1], b'Z' | b'z') {
        (&bytes[19..bytes.len() - 1], 0_i64)
    } else if bytes.len() >= 25 && matches!(bytes[bytes.len() - 6], b'+' | b'-') {
        let tz_start = bytes.len() - 6;
        let tz = &bytes[tz_start..];
        if tz[3] != b':' {
            return Err(TimeError::InvalidFormat);
        }
        let sign: i64 = if tz[0] == b'+' { 1 } else { -1 };
        let tz_hour = parse_ascii_digits_checked(&tz[1..3])?;
        let tz_minute = parse_ascii_digits_checked(&tz[4..6])?;
        if tz_hour > 23 || tz_minute > 59 {
            return Err(TimeError::OutOfRange);
        }
        let offset = sign * (tz_hour as i64 * 3_600 + tz_minute as i64 * 60);
        (&bytes[19..tz_start], offset)
    } else {
        return Err(TimeError::InvalidFormat);
    };

    if !fractional.is_empty()
        && (fractional.len() < 2
            || fractional[0] != b'.'
            || !fractional[1..].iter().all(u8::is_ascii_digit))
    {
        return Err(TimeError::InvalidFormat);
    }

    let year = parse_ascii_digits_checked(&bytes[0..4])?;
    let month = parse_ascii_digits_checked(&bytes[5..7])?;
    let day = parse_ascii_digits_checked(&bytes[8..10])?;
    let hour = parse_ascii_digits_checked(&bytes[11..13])?;
    let minute = parse_ascii_digits_checked(&bytes[14..16])?;
    let second = parse_ascii_digits_checked(&bytes[17..19])?;

    let local_secs = signed_unix_secs_from_parts(year, month, day, hour, minute, second)?;
    local_secs.checked_sub(offset_secs).ok_or(TimeError::Overflow)
}

/// Reports whether `raw` is a valid RFC 3339 UTC timestamp with a strict
/// uppercase `Z` suffix (`YYYY-MM-DDTHH:MM:SS(.frac)?Z`, `1970-01-01` or
/// later).
#[must_use]
pub fn is_valid_utc_rfc3339(raw: &str) -> bool {
    parse_rfc3339_utc_secs(raw).is_ok()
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
    if input.len() != 20 {
        bail!("invalid ISO-8601 UTC timestamp '{input}'");
    }

    parse_rfc3339_utc_secs(input).map_err(|err| match err {
        TimeError::InvalidFormat => anyhow::anyhow!("invalid ISO-8601 UTC timestamp '{input}'"),
        TimeError::OutOfRange => anyhow::anyhow!("out-of-range ISO-8601 UTC timestamp '{input}'"),
        TimeError::PreEpoch => anyhow::anyhow!("pre-epoch ISO-8601 UTC timestamp '{input}'"),
        TimeError::Overflow => anyhow::anyhow!("overflowing ISO-8601 UTC timestamp '{input}'"),
    })
}

fn parse_ascii_digits_checked(slice: &[u8]) -> std::result::Result<u64, TimeError> {
    let mut value = 0_u64;
    for &byte in slice {
        if !byte.is_ascii_digit() {
            return Err(TimeError::InvalidFormat);
        }
        value = value * 10 + u64::from(byte - b'0');
    }
    Ok(value)
}

fn unix_secs_from_parts(
    year: u64,
    month: u64,
    day: u64,
    hour: u64,
    minute: u64,
    second: u64,
) -> std::result::Result<u64, TimeError> {
    if year < 1970 {
        return Err(TimeError::PreEpoch);
    }
    if !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 59 {
        return Err(TimeError::OutOfRange);
    }
    let year_i64 = i64::try_from(year).map_err(|_| TimeError::Overflow)?;
    let month_u32 = u32::try_from(month).map_err(|_| TimeError::OutOfRange)?;
    let day_u32 = u32::try_from(day).map_err(|_| TimeError::OutOfRange)?;
    let max_day = days_in_month(year_i64, month_u32);
    if day_u32 < 1 || day_u32 > max_day {
        return Err(TimeError::OutOfRange);
    }

    let days = days_from_civil(year_i64, month_u32, day_u32);
    let days_u64 = u64::try_from(days).map_err(|_| TimeError::PreEpoch)?;
    days_u64
        .checked_mul(86_400)
        .and_then(|secs| secs.checked_add(hour * 3_600 + minute * 60 + second))
        .ok_or(TimeError::Overflow)
}

fn signed_unix_secs_from_parts(
    year: u64,
    month: u64,
    day: u64,
    hour: u64,
    minute: u64,
    second: u64,
) -> std::result::Result<i64, TimeError> {
    if !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 59 {
        return Err(TimeError::OutOfRange);
    }
    let year_i64 = i64::try_from(year).map_err(|_| TimeError::Overflow)?;
    let month_u32 = u32::try_from(month).map_err(|_| TimeError::OutOfRange)?;
    let day_u32 = u32::try_from(day).map_err(|_| TimeError::OutOfRange)?;
    let max_day = days_in_month(year_i64, month_u32);
    if day_u32 < 1 || day_u32 > max_day {
        return Err(TimeError::OutOfRange);
    }

    let days = days_from_civil(year_i64, month_u32, day_u32);
    let time_of_day = (hour * 3_600 + minute * 60 + second) as i64;
    days.checked_mul(SECS_PER_DAY)
        .and_then(|secs| secs.checked_add(time_of_day))
        .ok_or(TimeError::Overflow)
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

    #[test]
    fn amz_date_and_utc_datetime_round_trip() {
        assert_eq!(format_amz_date_utc(-10), "19700101T000000Z");
        assert_eq!(format_amz_date_utc(0), "19700101T000000Z");
        let ts = 1_767_225_600_i64; // 2026-01-01T00:00:00Z
        assert_eq!(format_amz_date_utc(ts), "20260101T000000Z");
        assert_eq!(parse_amz_date_utc_secs("20260101T000000Z"), Ok(ts as u64));
        assert_eq!(format_utc_datetime(ts), "2026-01-01 00:00:00 UTC");
        assert_eq!(format_utc_datetime(-1), "1969-12-31 23:59:59 UTC");

        for invalid in [
            "",
            "2026-01-01T00:00:00Z",
            "20230229T000000Z",
            "19691231T235959Z",
            "20260101T240000Z",
            "20260101T000000+00:00",
        ] {
            assert!(
                parse_amz_date_utc_secs(invalid).is_err(),
                "expected {invalid:?} to fail"
            );
        }
    }

    #[test]
    fn rfc3339_utc_parser_accepts_optional_fraction_and_rejects_offsets() {
        let ts = 1_767_225_600_u64;
        assert_eq!(parse_rfc3339_utc_secs("2026-01-01T00:00:00Z"), Ok(ts));
        assert_eq!(parse_rfc3339_utc_secs("2026-01-01T00:00:00.123Z"), Ok(ts));
        assert_eq!(
            parse_rfc3339_utc_secs("2026-01-01T00:00:00.123456789Z"),
            Ok(ts)
        );

        for invalid in [
            "2026-01-01T00:00:00.Z",
            "2026-01-01T00:00:00.12aZ",
            "2026-01-01T00:00:00+00:00",
            "2026-01-01T00:00:00-05:00",
            "2026-01-01T00:00:00z",
            "2026-01-01T00:00:00",
        ] {
            assert!(
                parse_rfc3339_utc_secs(invalid).is_err(),
                "expected {invalid:?} to fail"
            );
            assert!(
                !is_valid_utc_rfc3339(invalid),
                "expected {invalid:?} to be invalid UTC RFC 3339"
            );
        }
        assert!(is_valid_utc_rfc3339("2026-01-01T00:00:00Z"));
        assert!(is_valid_utc_rfc3339("2026-01-01T00:00:00.123Z"));
    }

    #[test]
    fn rfc3339_secs_handles_offsets_case_and_pre_epoch() {
        let base = 1_773_576_000_i64; // 2026-03-15T12:00:00Z
        assert_eq!(parse_rfc3339_secs("2026-03-15T12:00:00Z"), Ok(base));
        assert_eq!(parse_rfc3339_secs("2026-03-15t12:00:00z"), Ok(base));
        assert_eq!(parse_rfc3339_secs("2026-03-15T12:00:00.987Z"), Ok(base));
        assert_eq!(parse_rfc3339_secs("2026-03-15T17:30:00+05:30"), Ok(base));
        assert_eq!(
            parse_rfc3339_secs("2026-03-15T17:30:00.250+05:30"),
            Ok(base)
        );
        assert_eq!(parse_rfc3339_secs("2026-03-15T08:00:00-04:00"), Ok(base));
        assert_eq!(parse_rfc3339_secs("2026-03-15T12:00:00+00:00"), Ok(base));
        assert_eq!(parse_rfc3339_secs("1969-12-31T23:59:59Z"), Ok(-1));
        assert_eq!(parse_rfc3339_secs("1969-12-31T23:00:00-01:00"), Ok(0));
        assert_eq!(parse_rfc3339_secs("1970-01-01T00:00:00+01:00"), Ok(-3_600));

        for invalid in [
            "",
            "2026-03-15T12:00:00",
            "2026-03-15T12:00:00+24:00",
            "2026-03-15T12:00:00-00:60",
            "2026-03-15T12:00:00+0530",
            "2026-03-15T12:00:00.Z",
            "2026-03-15 12:00:00Z",
            "2023-02-29T00:00:00Z",
        ] {
            assert!(
                parse_rfc3339_secs(invalid).is_err(),
                "expected {invalid:?} to fail"
            );
        }
    }
}
