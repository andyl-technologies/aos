//! Byte-size and aligned UTF-8 table formatting helpers for CLI output.

use console::{Style, measure_text_width};

pub use aos_core::fmt::format_bytes_iec as format_size;
pub(super) use aos_core::fmt::format_bytes_iec as format_bytes;

/// Formats an aligned plain-text table from `headers` and `rows` using terminal
/// display widths (UTF-8 and ANSI-escape aware).
#[must_use]
pub fn format_table(headers: &[&str], rows: &[Vec<String>]) -> Vec<String> {
    format_styled_table(headers, rows, None)
}

pub(super) fn format_styled_table(
    headers: &[&str],
    rows: &[Vec<String>],
    header_style: Option<&Style>,
) -> Vec<String> {
    let column_count = headers
        .len()
        .max(rows.iter().map(Vec::len).max().unwrap_or(0));
    if column_count == 0 {
        return Vec::new();
    }

    let mut widths = vec![0usize; column_count];
    for (idx, header) in headers.iter().enumerate() {
        widths[idx] = widths[idx].max(measure_text_width(header));
    }
    for row in rows {
        for (idx, cell) in row.iter().enumerate() {
            widths[idx] = widths[idx].max(measure_text_width(cell));
        }
    }

    let mut lines = Vec::with_capacity(rows.len() + usize::from(!headers.is_empty()));
    if !headers.is_empty() {
        let header_line = format_table_row(headers.iter().copied(), &widths, header_style);
        lines.push(header_line);
    }
    for row in rows {
        lines.push(format_table_row(
            row.iter().map(String::as_str),
            &widths,
            None,
        ));
    }
    lines
}

fn format_table_row<'a>(
    cells: impl Iterator<Item = &'a str>,
    widths: &[usize],
    style: Option<&Style>,
) -> String {
    let collected: Vec<&'a str> = cells.collect();
    let mut line = String::new();
    for (idx, width) in widths.iter().enumerate() {
        let cell = collected.get(idx).copied().unwrap_or("");
        if idx > 0 {
            line.push_str("  ");
        }
        let rendered = match style {
            Some(s) => s.apply_to(cell).to_string(),
            None => cell.to_string(),
        };
        line.push_str(&rendered);
        if idx + 1 < widths.len() {
            let padding = width.saturating_sub(measure_text_width(cell));
            for _ in 0..padding {
                line.push(' ');
            }
        }
    }
    line
}
