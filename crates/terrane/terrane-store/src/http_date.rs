//! Pure-Rust RFC 7231 IMF-fixdate parser and formatter for HTTP `Date` headers.
//!
//! Used by the S3 and HTTP gateway backends to extract the object store's
//! authoritative `store_now` clock from HTTP `Date:` response headers without
//! external date/time dependencies or floating-point arithmetic.
//!
//! # Accepted format
//!
//! ```text
//! Sun, 06 Nov 1994 08:49:37 GMT
//! ```

const WEEKDAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

fn parse_month(text: &str) -> Option<u32> {
    MONTHS
        .iter()
        .position(|&m| m == text)
        .and_then(|idx| u32::try_from(idx + 1).ok())
}

fn parse_fixed_u32(text: &str, expected_len: usize) -> Option<u32> {
    if text.len() != expected_len || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse::<u32>().ok()
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Converts a Gregorian civil date `(year, month, day)` into days since
/// 1970-01-01 using Howard Hinnant's exact integer algorithm.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let m = i64::from(month);
    let d = i64::from(day);
    let y = year - i64::from(m <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Converts days since 1970-01-01 back into `(year, month, day)`.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + i64::from(m <= 2);
    (
        year,
        u32::try_from(m).unwrap_or(1),
        u32::try_from(d).unwrap_or(1),
    )
}

/// Parses an RFC 7231 IMF-fixdate string (e.g. `Sun, 06 Nov 1994 08:49:37 GMT`)
/// into Unix epoch seconds (`u64`).
///
/// Rejects malformed dates, invalid calendar days, non-GMT timezones, and
/// timestamps before `1970-01-01T00:00:00Z`.
#[must_use]
pub fn parse_http_date(header: &str) -> Option<u64> {
    let trimmed = header.trim();
    let (weekday, rest) = trimmed.split_once(", ")?;
    if !WEEKDAYS.contains(&weekday) {
        return None;
    }

    let parts: Vec<&str> = rest.split(' ').collect();
    if parts.len() != 5 || parts[4] != "GMT" {
        return None;
    }

    let day = parse_fixed_u32(parts[0], 2)?;
    let month = parse_month(parts[1])?;
    let year = i64::from(parse_fixed_u32(parts[2], 4)?);
    if day == 0 || day > days_in_month(year, month) {
        return None;
    }

    let time_parts: Vec<&str> = parts[3].split(':').collect();
    if time_parts.len() != 3 {
        return None;
    }
    let hour = parse_fixed_u32(time_parts[0], 2)?;
    let minute = parse_fixed_u32(time_parts[1], 2)?;
    let second = parse_fixed_u32(time_parts[2], 2)?;
    if hour > 23 || minute > 59 || second > 60 {
        return None;
    }

    let days = days_from_civil(year, month, day);
    if days < 0 {
        return None;
    }

    let secs = days
        .checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3_600)?
        .checked_add(i64::from(minute) * 60)?
        .checked_add(i64::from(second.min(59)))?;
    u64::try_from(secs).ok()
}

/// Formats a Unix epoch timestamp (`u64` seconds) as an RFC 7231 IMF-fixdate
/// string in GMT.
#[must_use]
pub fn format_http_date(unix_secs: u64) -> String {
    let days_u64 = unix_secs / 86_400;
    let rem = unix_secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    let weekday_idx = usize::try_from(days_u64 % 7).unwrap_or(0);
    let weekday = WEEKDAYS[weekday_idx];
    let days_i64 = i64::try_from(days_u64).unwrap_or(0);
    let (year, month, day) = civil_from_days(days_i64);
    let month_idx = usize::try_from(month.saturating_sub(1)).unwrap_or(0);
    let month_name = MONTHS.get(month_idx).copied().unwrap_or("Jan");

    format!("{weekday}, {day:02} {month_name} {year:04} {hour:02}:{minute:02}:{second:02} GMT")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rfc7231_imf_fixdate_examples() {
        assert_eq!(parse_http_date("Thu, 01 Jan 1970 00:00:00 GMT"), Some(0));
        assert_eq!(
            parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT"),
            Some(784_111_777)
        );
        assert_eq!(
            parse_http_date("Thu, 29 Feb 2024 12:34:56 GMT"),
            Some(1_709_210_096)
        );
        assert_eq!(parse_http_date("Wed, 29 Feb 2023 12:34:56 GMT"), None);
        assert_eq!(parse_http_date("Sun, 06 Nov 1994 08:49:37 UTC"), None);
        assert_eq!(parse_http_date("not-a-date"), None);
    }

    #[test]
    fn format_and_parse_round_trip() {
        for ts in [
            0u64,
            784_111_777,
            1_700_000_000,
            1_709_210_096,
            2_000_000_000,
        ] {
            let formatted = format_http_date(ts);
            assert_eq!(parse_http_date(&formatted), Some(ts));
        }
    }
}
