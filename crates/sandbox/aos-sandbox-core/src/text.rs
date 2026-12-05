//! Decimal numbers, safe names, and canonical host paths.
//!
//! Mirrors `Sandbox.Text`. Every user-chosen identifier (sandbox, snapshot,
//! export, attachment, secret, socket) is validated by [`valid_name`] so it is
//! always a single path component and never begins with `-` or `.`.

/// Maximum number of decimal digits accepted by [`parse_number`].
pub const MAX_DIGITS: usize = 18;

/// Maximum length of a safe name accepted by [`valid_name`].
pub const MAX_NAME: usize = 63;

/// Maximum length of a canonical host path accepted by [`valid_path`].
pub const MAX_PATH: usize = 4096;

/// Formats a non-negative integer in canonical decimal without leading zeros.
#[must_use]
pub fn decimal(value: u64) -> String {
    value.to_string()
}

/// Parses 1 to [`MAX_DIGITS`] ASCII decimal digits into a `u64`.
///
/// Leading zeros are accepted (matching `Sandbox.Text.number?`), while signs,
/// whitespace, empty strings, and strings longer than 18 digits return `None`.
#[must_use]
pub fn parse_number(input: &str) -> Option<u64> {
    if input.is_empty() || input.len() > MAX_DIGITS {
        return None;
    }

    let mut acc: u64 = 0;
    for ch in input.chars() {
        let digit = ch.to_digit(10)?;
        acc = acc.checked_mul(10)?.checked_add(u64::from(digit))?;
    }
    Some(acc)
}

/// Returns whether `ch` may begin a safe sandbox name (`a-z` or `0-9`).
#[must_use]
pub fn is_name_start(ch: char) -> bool {
    ch.is_ascii_lowercase() || ch.is_ascii_digit()
}

/// Returns whether `ch` may appear after the first character of a safe name.
#[must_use]
pub fn is_name_char(ch: char) -> bool {
    is_name_start(ch) || matches!(ch, '-' | '.' | '_')
}

/// Validates a safe single-component name (1 to 63 chars, `[a-z0-9][a-z0-9._-]*`).
#[must_use]
pub fn valid_name(input: &str) -> bool {
    let mut chars = input.chars();
    let Some(first) = chars.next() else {
        return false;
    };

    is_name_start(first) && chars.all(is_name_char) && input.chars().count() <= MAX_NAME
}

/// Validates a single path component (non-empty, not `.` or `..`, no control chars).
#[must_use]
pub fn valid_component(part: &str) -> bool {
    !part.is_empty()
        && part != "."
        && part != ".."
        && part.chars().all(|ch| {
            let code = ch as u32;
            code >= 32 && code != 127
        })
}

/// Validates an absolute canonical host path.
///
/// Rejects relative paths, `/` alone, empty components (`//`), `.` or `..`,
/// control characters, and paths exceeding [`MAX_PATH`] characters.
#[must_use]
pub fn valid_path(input: &str) -> bool {
    let parts: Vec<&str> = input.split('/').collect();
    if parts.len() < 2 || !parts[0].is_empty() {
        return false;
    }

    parts[1..].iter().all(|part| valid_component(part)) && input.chars().count() <= MAX_PATH
}

/// Returns whether `path` equals `root` or lies beneath `root` component-wise.
#[must_use]
pub fn beneath(root: &str, path: &str) -> bool {
    let root_parts: Vec<&str> = root.split('/').collect();
    let path_parts: Vec<&str> = path.split('/').collect();
    path_parts.starts_with(&root_parts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_numbers_names_and_paths() {
        assert_eq!(parse_number("042"), Some(42));
        assert_eq!(parse_number(""), None);
        assert_eq!(parse_number("12a"), None);
        assert!(valid_name("build-1.x_y"));
        assert!(!valid_name("-rf"));
        assert!(!valid_name(".."));
        assert!(!valid_name("a/b"));
        assert!(valid_path("/home/u/src"));
        assert!(!valid_path("/home/../etc"));
        assert!(!valid_path("/"));
        assert!(!valid_path("relative"));
        assert!(beneath("/home/u", "/home/u/src"));
        assert!(!beneath("/home/u", "/home/user"));
    }
}
