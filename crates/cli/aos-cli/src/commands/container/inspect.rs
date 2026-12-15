//! Local and remote OCI container image inspection and rendering.

use std::path::Path;

use anyhow::{Context, Result};
use aos_cli_ui::output::{OutputMode, Printer};
use aos_nix::NixRunner;
use aos_oci::{
    ArtifactFormat, PlatformSelector, RegistryReference, prepare_layout, read_verified_index,
    verify_layout,
};
use serde_json::json;

use super::OUTPUT_SCHEMA;
use super::definition::{build_local, parse_platform, validate_definition_name};
use super::transfer::pull_layout;

pub(super) async fn inspect(
    target: &str,
    platform: Option<&str>,
    raw: bool,
    hub: Option<&str>,
    token: Option<&str>,
    verbose: u8,
    printer: &Printer,
) -> Result<()> {
    let selector = parse_platform(platform)?;
    let path = Path::new(target);
    if path.exists() {
        return inspect_path(path, &selector, raw, printer);
    }

    if let Ok(reference) = RegistryReference::parse(target) {
        let temporary = tokio::task::spawn_blocking(tempfile::tempdir)
            .await
            .context("joining registry inspection tempdir worker")?
            .context("creating registry inspection directory")?;
        // PullDestination claims a previously absent directory by writing its
        // identity marker.  Keep the TempDir as the private parent and let the
        // pull create a child, rather than presenting TempDir's existing root
        // as unowned resumable state.
        let layout = temporary.path().join("layout");
        let result =
            match pull_layout(&reference, layout.clone(), selector, hub, token, printer).await {
                Ok(verified) => render_inspection(&layout, target, &verified, raw, printer),
                Err(error) => Err(error),
            };
        let _ = tokio::task::spawn_blocking(move || temporary.close()).await;
        return result;
    }

    validate_definition_name(target).with_context(|| {
        "inspect target is neither an existing path, a registry reference, nor a definition name"
    })?;
    let nix = NixRunner::new(verbose, printer.mode() == OutputMode::Quiet)?;
    let produced = build_local(
        &nix,
        target,
        &selector,
        ArtifactFormat::OciLayout,
        None,
        printer,
    )?;
    inspect_path(&produced.store_path, &selector, raw, printer)
}

fn inspect_path(
    source: &Path,
    selector: &PlatformSelector,
    raw: bool,
    printer: &Printer,
) -> Result<()> {
    let prepared = prepare_layout(source)?;
    let verified = verify_layout(prepared.root(), Some(selector))?;
    render_inspection(
        prepared.root(),
        &source.display().to_string(),
        &verified,
        raw,
        printer,
    )
}

fn render_inspection(
    root: &Path,
    source: &str,
    verified: &aos_oci::VerifiedImage,
    raw: bool,
    printer: &Printer,
) -> Result<()> {
    if raw {
        let bytes = read_verified_index(root, &verified.index_digest)?;
        let value = std::str::from_utf8(&bytes).context("OCI index JSON is not UTF-8")?;
        printer.raw(value);
        return Ok(());
    }
    let output = json!({
        "schema": OUTPUT_SCHEMA,
        "operation": "inspect",
        "source": source,
        "image": verified,
    });
    if printer.json_if_active(&output) {
        return Ok(());
    }
    printer.header(&format!("Container artifact: {source}"));
    printer.kv(
        "Platform",
        &format!(
            "{}/{}",
            verified.platform.os, verified.platform.architecture
        ),
    );
    printer.kv("Index", &verified.index_digest.to_string());
    printer.kv("Manifest", &verified.manifest.digest.to_string());
    printer.kv("Layers", &verified.layers.len().to_string());
    printer.kv("Compressed bytes", &verified.compressed_bytes.to_string());
    printer.kv(
        "Uncompressed bytes",
        &verified.uncompressed_bytes.to_string(),
    );
    Ok(())
}
