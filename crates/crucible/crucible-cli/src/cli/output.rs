//! Shared structured report rendering and printing helpers for CLI commands.

use serde::Serialize;

use super::{CliError, OutputFormat, backend_error};

/// Renders `report` as JSON (`Json`) or JSONL (`Jsonl`), or delegates human
/// formats (`Table` / `Markdown`) to `render_human`.
///
/// # Errors
///
/// Returns [`CliError`] when JSON serialization or the human formatter fails.
pub(crate) fn render_structured<T, F>(
    report: &T,
    format: OutputFormat,
    error_context: &str,
    render_human: F,
) -> Result<String, CliError>
where
    T: Serialize + ?Sized,
    F: FnOnce(OutputFormat) -> Result<String, CliError>,
{
    match format {
        OutputFormat::Jsonl => serde_json::to_string(report)
            .map_err(|error| backend_error(format!("{error_context}: {error}"))),
        OutputFormat::Json => serde_json::to_string_pretty(report)
            .map_err(|error| backend_error(format!("{error_context}: {error}"))),
        other => render_human(other),
    }
}

/// Renders `report` as compact JSON for both `Json` and `Jsonl`, or delegates
/// human formats to `render_human`.
///
/// # Errors
///
/// Returns [`CliError`] when JSON serialization or the human formatter fails.
pub(crate) fn render_compact_structured<T, F>(
    report: &T,
    format: OutputFormat,
    error_context: &str,
    render_human: F,
) -> Result<String, CliError>
where
    T: Serialize + ?Sized,
    F: FnOnce(OutputFormat) -> Result<String, CliError>,
{
    match format {
        OutputFormat::Json | OutputFormat::Jsonl => serde_json::to_string(report)
            .map_err(|error| backend_error(format!("{error_context}: {error}"))),
        other => render_human(other),
    }
}

/// Renders key-value rows as an aligned table or a two-column Markdown table.
pub(crate) fn render_field_rows<K, V>(
    rows: impl IntoIterator<Item = (K, V)>,
    format: OutputFormat,
    key_width: usize,
) -> String
where
    K: std::fmt::Display,
    V: std::fmt::Display,
{
    match format {
        OutputFormat::Markdown => {
            let mut output = String::from("| Field | Value |\n| --- | --- |\n");
            for (field, value) in rows {
                output.push_str(&format!("| {field} | {value} |\n"));
            }
            output.trim_end().to_owned()
        }
        _ => rows
            .into_iter()
            .map(|(field, value)| format!("{field:<key_width$} {value}"))
            .collect::<Vec<_>>()
            .join("\n"),
    }
}

/// Prints a rendered CLI report line to stdout.
///
/// # Errors
///
/// Propagates any error returned by the renderer.
pub(crate) fn print_rendered(rendered: Result<String, CliError>) -> Result<(), CliError> {
    println!("{}", rendered?);
    Ok(())
}
