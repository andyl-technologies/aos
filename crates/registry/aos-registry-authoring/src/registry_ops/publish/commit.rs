//! Store-graph authoring, publication commits, and operator reporting.

use anyhow::{Context, Result};
use aos_cli_ui::output::{OutputMode, Printer};

use crate::registry::store::{self, StoreGraphBatch};
use crate::registry_ops::config::{format_size, registry_content_addressed};
use crate::registry_ops::git::{
    commit_registry_paths, current_git_head, refresh_registry_object_store,
};
use crate::registry_ops::store_paths::{StoreWriteReport, write_store_files_with_batch};
use crate::registry_ops::workflow::{current_git_branch, git_branch_entries};

use super::metadata::ValidatedPublishInputs;
use super::{PublishRequest, RegistryPublishTarget};

/// Prints the dry-run summary for a validated publication without mutating disk.
pub(super) async fn print_publish_dry_run(
    target: &RegistryPublishTarget<'_>,
    inputs: &ValidatedPublishInputs<'_>,
) -> Result<()> {
    let toml_exists = tokio::fs::try_exists(&inputs.toml_path).await?;
    target.printer.info(&format!(
        "Would publish {} {} ({}) to registry '{}'",
        inputs.pkg_name,
        inputs.pkg_version,
        inputs.platform,
        target.dir.display()
    ));
    target
        .printer
        .kv("Would write", &inputs.toml_path.display().to_string());
    target.printer.kv(
        "Entry",
        if toml_exists {
            "added to the existing package TOML"
        } else {
            "a new package TOML"
        },
    );
    target
        .printer
        .info("Dry run: nothing was written, signed, or committed.");
    Ok(())
}

/// Writes `store/` realisation graphs for the package and every attached image
/// artifact.
pub(super) fn write_publication_store_graphs(
    target: &RegistryPublishTarget<'_>,
    inputs: &ValidatedPublishInputs<'_>,
    request: &PublishRequest<'_>,
    content_addressed_override: Option<bool>,
    store_batch: Option<&StoreGraphBatch>,
) -> Result<(StoreWriteReport, Vec<StoreWriteReport>)> {
    let content_addressed = content_addressed_override
        .unwrap_or_else(|| registry_content_addressed(target.dir))
        && !request.no_ca;
    let store_report = write_store_files_with_batch(
        target.store,
        target.dir,
        &inputs.info.path,
        content_addressed,
        request.bless,
        store_batch,
        target.printer,
    )
    .with_context(|| format!("writing store/ realisation graph for {}", inputs.info.path))?;

    let mut image_store_reports = Vec::with_capacity(inputs.image_infos.len() * 3);
    for image in &inputs.image_infos {
        for artifact in [&image.payload, &image.store, &image.info_store] {
            image_store_reports.push(
                write_store_files_with_batch(
                    target.store,
                    target.dir,
                    &artifact.path,
                    content_addressed,
                    request.bless,
                    store_batch,
                    target.printer,
                )
                .with_context(|| {
                    format!("writing store/ realisation graph for {}", artifact.path)
                })?,
            );
        }
    }

    Ok((store_report, image_store_reports))
}

/// Prints human-readable publication summary fields, creates the Git commit
/// when requested, refreshes the dumb-HTTP object store, and emits JSON output.
pub(super) fn commit_and_report_publication(
    target: &RegistryPublishTarget<'_>,
    inputs: &ValidatedPublishInputs<'_>,
    request: &PublishRequest<'_>,
    store_report: &StoreWriteReport,
    image_store_reports: &[StoreWriteReport],
) -> Result<()> {
    print_publication_summary(
        target.printer,
        inputs,
        request,
        store_report,
        image_store_reports,
    );

    let mut committed = false;
    let mut commit_message = None;
    if !request.no_commit {
        let default_msg = format!(
            "publish {} {} ({})",
            inputs.pkg_name, inputs.pkg_version, inputs.platform
        );
        let msg = request.message.unwrap_or(&default_msg);
        let staged_paths = vec![inputs.toml_path.clone(), target.dir.join(store::STORE_DIR)];
        commit_registry_paths(
            target.dir,
            msg,
            &staged_paths,
            inputs.signing_key.as_ref().map(|k| k.path()),
        )?;
        refresh_registry_object_store(target.dir)
            .context("refreshing dumb-HTTP object store after publish")?;
        committed = true;
        commit_message = Some(msg.to_string());
        target.printer.success(&format!("Committed: {msg}"));
    } else {
        target.printer.info("Skipped commit (--no-commit).");
    }

    if target.printer.mode() == OutputMode::Json {
        emit_publication_json(
            target,
            inputs,
            request,
            store_report,
            committed,
            commit_message,
        )?;
    }

    Ok(())
}

fn print_publication_summary(
    printer: &Printer,
    inputs: &ValidatedPublishInputs<'_>,
    request: &PublishRequest<'_>,
    store_report: &StoreWriteReport,
    image_store_reports: &[StoreWriteReport],
) {
    printer.step(4, 4, "Done.");
    printer.kv("Package", &inputs.pkg_name);
    printer.kv("Version", &inputs.pkg_version);
    printer.kv("Platform", &inputs.platform);
    printer.kv("Store path", &inputs.info.path);
    printer.kv("NAR hash", &inputs.info.nar_hash);
    printer.kv("NAR size", &format_size(inputs.info.nar_size));
    printer.kv("Closure size", &format_size(inputs.info.closure_size));
    printer.kv("Store graph", &store_report.summary());
    for (index, report) in image_store_reports.iter().enumerate() {
        printer.kv(
            &format!("Image artifact graph {}", index + 1),
            &report.summary(),
        );
    }
    if let Some(source_info) = &inputs.source_info {
        printer.kv("Source drv", &source_info.path);
    }
    if request.sysroot {
        printer.kv("Sysroot", "true");
    }
    if let Some(prev) = request.previous {
        printer.kv("Previous", prev);
    }
    for image in &inputs.image_infos {
        printer.kv(&format!("Image ({})", image.format), &image.store.path);
        printer.kv("  File", &image.delivery.filename);
        printer.kv("  SHA-256", &image.delivery.sha256);
        printer.kv(
            "  Artifact contract",
            &image.delivery.artifact_contract.schema,
        );
    }
}

fn emit_publication_json(
    target: &RegistryPublishTarget<'_>,
    inputs: &ValidatedPublishInputs<'_>,
    request: &PublishRequest<'_>,
    store_report: &StoreWriteReport,
    committed: bool,
    commit_message: Option<String>,
) -> Result<()> {
    let source = inputs.source_info.as_ref().map(|source| {
        serde_json::json!({
            "store_path": source.path.as_str(),
            "nar_hash": source.nar_hash.as_str(),
            "nar_size": source.nar_size,
        })
    });
    let images = inputs
        .image_infos
        .iter()
        .map(|image| {
            serde_json::json!({
                "format": image.format.as_str(),
                "store_path": image.store.path.as_str(),
                "nar_hash": image.store.nar_hash.as_str(),
                "nar_size": image.store.nar_size,
                "delivery": &image.delivery,
                "artifact_contract": &image.delivery.artifact_contract,
            })
        })
        .collect::<Vec<_>>();
    target.printer.json(&serde_json::json!({
        "action": "publish",
        "registry": target.name,
        "package": inputs.pkg_name,
        "version": inputs.pkg_version,
        "platform": inputs.platform,
        "store_path": inputs.info.path,
        "nar_hash": inputs.info.nar_hash,
        "nar_size": inputs.info.nar_size,
        "closure_size": inputs.info.closure_size,
        "store_graph": {
            "created": store_report.created,
            "blessed": store_report.blessed,
            "unchanged": store_report.unchanged,
            "content_addressed": store_report.content_addressed,
        },
        "references": inputs.info.references,
        "source": source,
        "sysroot": request.sysroot,
        "previous": request.previous,
        "images": images,
        "package_file": inputs
            .toml_path
            .strip_prefix(target.dir)
            .unwrap_or(&inputs.toml_path)
            .display()
            .to_string(),
        "committed": committed,
        "commit_message": commit_message,
        "current": current_git_branch(target.dir)?,
        "head": current_git_head(target.dir)?,
        "branches": git_branch_entries(target.dir)?,
    }));
    Ok(())
}
