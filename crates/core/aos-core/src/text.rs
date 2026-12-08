//! Portable text escaping, percent-encoding, truncation, and slug helpers.
//!
//! Every function in this module is pure, panic-free on arbitrary UTF-8 input,
//! performs no I/O, and compiles cleanly to native and WebAssembly targets.

use thiserror::Error;

/// Reports why a text value cannot be encoded into the target grammar.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum TextError {
    /// Nix string literals cannot contain embedded NUL bytes.
    #[error("Nix string literal cannot contain a NUL byte")]
    NulByte,
}

/// Appends HTML-escaped `input` to `output` in a single pass.
///
/// Escapes `&`, `<`, `>`, `"`, and `'` (as `&#39;`), making the output safe
/// for HTML text content and quoted attribute values.
pub fn escape_html_into(input: &str, output: &mut String) {
    output.reserve(input.len());
    for ch in input.chars() {
        match ch {
            '&' => output.push_str("&amp;"),
            '<' => output.push_str("&lt;"),
            '>' => output.push_str("&gt;"),
            '"' => output.push_str("&quot;"),
            '\'' => output.push_str("&#39;"),
            other => output.push(other),
        }
    }
}

/// Escapes `input` for HTML text and attribute contexts in a single pass.
#[must_use]
pub fn escape_html(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    escape_html_into(input, &mut output);
    output
}

/// Appends XML-escaped `input` to `output` in a single pass.
///
/// Escapes the five predefined XML entities (`&`, `<`, `>`, `"`, and `'` as
/// `&apos;`).
pub fn escape_xml_into(input: &str, output: &mut String) {
    output.reserve(input.len());
    for ch in input.chars() {
        match ch {
            '&' => output.push_str("&amp;"),
            '<' => output.push_str("&lt;"),
            '>' => output.push_str("&gt;"),
            '"' => output.push_str("&quot;"),
            '\'' => output.push_str("&apos;"),
            other => output.push(other),
        }
    }
}

/// Escapes `input` using the five predefined XML character entities in a single
/// pass.
#[must_use]
pub fn escape_xml(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    escape_xml_into(input, &mut output);
    output
}

/// Percent-encodes `input` according to RFC 3986 unreserved-character rules.
///
/// Unreserved ASCII bytes (`A-Z`, `a-z`, `0-9`, `-`, `_`, `.`, `~`) pass
/// through unchanged. When `encode_slash` is `false`, `/` is also left
/// unencoded (matching canonical URI path encoding in AWS SigV4); when `true`,
/// `/` is encoded as `%2F`. Every other byte is emitted as `%XX` with uppercase
/// hexadecimal digits.
#[must_use]
pub fn percent_encode_rfc3986(input: &str, encode_slash: bool) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";

    let mut out = String::with_capacity(input.len());
    for &byte in input.as_bytes() {
        let keep = byte.is_ascii_alphanumeric()
            || matches!(byte, b'-' | b'_' | b'.' | b'~')
            || (byte == b'/' && !encode_slash);
        if keep {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
    }
    out
}

/// Renders `value` as a double-quoted Nix string literal.
///
/// Escapes `\`, `"`, `${`, `\n`, `\r`, and `\t` so arbitrary non-NUL strings
/// round-trip safely through the Nix expression parser without triggering
/// antiquotation.
///
/// # Errors
///
/// Returns [`TextError::NulByte`] if `value` contains an embedded NUL (`\0`)
/// byte, which Nix string literals cannot represent.
pub fn escape_nix_string(value: &str) -> Result<String, TextError> {
    if value.as_bytes().contains(&0) {
        return Err(TextError::NulByte);
    }

    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    let mut chars = value.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '$' if chars.peek() == Some(&'{') => out.push_str("\\$"),
            other => out.push(other),
        }
    }
    out.push('"');
    Ok(out)
}

/// Returns a prefix slice of `input` containing at most `max_chars` Unicode
/// scalar values without splitting any multi-byte UTF-8 sequence.
#[must_use]
pub fn truncate_chars(input: &str, max_chars: usize) -> &str {
    match input.char_indices().nth(max_chars) {
        Some((byte_idx, _)) => &input[..byte_idx],
        None => input,
    }
}

/// Truncates `input` to at most `max_chars` Unicode scalar values, appending a
/// trailing ellipsis (`…`) when characters were omitted.
///
/// When `max_chars` is `0`, returns an empty string.
#[must_use]
pub fn truncate_with_ellipsis(input: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }

    if input.char_indices().nth(max_chars).is_none() {
        return input.to_owned();
    }

    let prefix = truncate_chars(input, max_chars - 1);
    let mut out = String::with_capacity(prefix.len() + '…'.len_utf8());
    out.push_str(prefix);
    out.push('…');
    out
}

/// Converts `value` into a lowercase ASCII alphanumeric hyphen-delimited slug
/// bounded to at most `max_bytes` bytes with no leading or trailing hyphens.
#[must_use]
pub fn slugify(value: &str, max_bytes: usize) -> String {
    let mut output = String::with_capacity(value.len().min(max_bytes));
    let mut separator = false;

    for ch in value.chars() {
        if ch.is_ascii_alphanumeric() {
            let needs_sep = separator && !output.is_empty();
            let needed = usize::from(needs_sep) + 1;
            if output.len() + needed > max_bytes {
                break;
            }
            if needs_sep {
                output.push('-');
            }
            output.push(ch.to_ascii_lowercase());
            separator = false;
        } else {
            separator = true;
        }
        if output.len() >= max_bytes {
            break;
        }
    }

    output.trim_end_matches('-').to_owned()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn html_and_xml_escaping_differ_only_on_single_quote() {
        let raw = r#"<a href="x&y">'z'</a>"#;
        assert_eq!(
            escape_html(raw),
            "&lt;a href=&quot;x&amp;y&quot;&gt;&#39;z&#39;&lt;/a&gt;"
        );
        assert_eq!(
            escape_xml(raw),
            "&lt;a href=&quot;x&amp;y&quot;&gt;&apos;z&apos;&lt;/a&gt;"
        );

        let mut buf = String::from("pre:");
        escape_html_into("a'b", &mut buf);
        assert_eq!(buf, "pre:a&#39;b");

        let mut xml_buf = String::from("pre:");
        escape_xml_into("a'b", &mut xml_buf);
        assert_eq!(xml_buf, "pre:a&apos;b");
    }

    #[test]
    fn percent_encode_follows_rfc3986_and_slash_flag() {
        assert_eq!(
            percent_encode_rfc3986("AZaz09-_.~/path space+?", false),
            "AZaz09-_.~/path%20space%2B%3F"
        );
        assert_eq!(percent_encode_rfc3986("a/b", true), "a%2Fb");
        assert_eq!(percent_encode_rfc3986("café", true), "caf%C3%A9");
    }

    #[test]
    fn escape_nix_string_escapes_special_sequences_and_rejects_nul() {
        assert_eq!(escape_nix_string("plain").unwrap(), "\"plain\"");
        assert_eq!(
            escape_nix_string("a\\b\"c\nd\re\tf${x}$y").unwrap(),
            "\"a\\\\b\\\"c\\nd\\re\\tf\\${x}$y\""
        );
        assert_eq!(escape_nix_string("a\0b"), Err(TextError::NulByte));
    }

    #[test]
    fn truncation_is_char_boundary_safe() {
        assert_eq!(truncate_chars("café", 3), "caf");
        assert_eq!(truncate_chars("café", 4), "café");
        assert_eq!(truncate_chars("café", 10), "café");
        assert_eq!(truncate_chars("héllo", 2), "hé");

        assert_eq!(truncate_with_ellipsis("café", 0), "");
        assert_eq!(truncate_with_ellipsis("café", 1), "…");
        assert_eq!(truncate_with_ellipsis("café", 3), "ca…");
        assert_eq!(truncate_with_ellipsis("café", 4), "café");
        assert_eq!(truncate_with_ellipsis("abcdef", 4), "abc…");
    }

    #[test]
    fn slugify_normalizes_separators_and_enforces_max_bytes() {
        assert_eq!(slugify("Hello, World! 123", 64), "hello-world-123");
        assert_eq!(slugify("___foo---bar___", 64), "foo-bar");
        assert_eq!(slugify("a/b/c", 3), "a-b");
        assert_eq!(slugify("abc def", 4), "abc");
        assert_eq!(slugify("abc", 0), "");
    }
}
