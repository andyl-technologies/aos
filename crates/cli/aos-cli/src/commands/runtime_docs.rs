//! Offline inspection and shared rendering of native runtime documents.
//!
//! Both `aos doc runtime` and `aos ability inspect` render checked
//! [`RuntimeDocument`] JSON files through [`emit_document`], ensuring
//! identical text, JSON, and standalone HTML formatting across both surfaces.

use std::path::Path;

use anyhow::{Context, Result};
use aos_cli_ui::output::{OutputMode, Printer};
use aos_module_docs::runtime::{MAX_RUNTIME_DOCUMENT_BYTES, RuntimeDocument};

use crate::cli::AbilityRenderFormat;

/// Reads and renders a native runtime document without invoking Nix or APM.
///
/// # Errors
///
/// Returns an error for an unreadable or invalid document or failed output write.
pub fn run(
    path: &Path,
    format: Option<AbilityRenderFormat>,
    output: Option<&Path>,
    printer: &Printer,
) -> Result<()> {
    let bytes = super::input::read_bounded_file(
        path,
        MAX_RUNTIME_DOCUMENT_BYTES as u64,
        "runtime document",
    )?;
    let document = RuntimeDocument::from_json(&bytes)?;
    emit_document(&document, format, output, printer)
}

/// Renders one checked [`RuntimeDocument`] to stdout or `--output`.
///
/// Shared by `aos doc runtime` and `aos ability inspect` so both surfaces emit
/// the same text, JSON, and HTML document representations.
///
/// # Errors
///
/// Returns an error if JSON serialization or writing to `output` fails.
pub(crate) fn emit_document(
    document: &RuntimeDocument,
    format: Option<AbilityRenderFormat>,
    output: Option<&Path>,
    printer: &Printer,
) -> Result<()> {
    let format = format.unwrap_or(if printer.mode() == OutputMode::Json {
        AbilityRenderFormat::Json
    } else {
        AbilityRenderFormat::Text
    });

    if let Some(output_path) = output {
        let rendered = render_document(document, format)?;
        aos_fs::write_atomic(
            output_path,
            rendered.as_bytes(),
            aos_fs::AtomicWriteOptions::new().mode(0o644),
        )
        .with_context(|| format!("writing {}", output_path.display()))?;
        return Ok(());
    }

    match format {
        AbilityRenderFormat::Json => printer.json(document.value()),
        AbilityRenderFormat::Text | AbilityRenderFormat::Html => {
            let rendered = render_document(document, format)?;
            printer.raw(&rendered);
        }
    }

    Ok(())
}

/// Renders a checked [`RuntimeDocument`] into a string for the requested format.
fn render_document(document: &RuntimeDocument, format: AbilityRenderFormat) -> Result<String> {
    match format {
        AbilityRenderFormat::Json => {
            serde_json::to_string_pretty(document.value()).context("serializing runtime document")
        }
        AbilityRenderFormat::Html => Ok(format!(
            "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><title>AOS runtime abilities</title><body>{}</body></html>",
            document.render_html()
        )),
        AbilityRenderFormat::Text => Ok(document.render_plain()),
    }
}
