//! Static Nix binary-cache generation, upload, and staged garbage collection.

use crate::CacheCommand;
use crate::registry::membership::HeadMembership;
use crate::registry::nixcache;
use crate::registry_ops::config::{
    format_size, registry_cache_max_age_days, registry_upload_auth_config, resolve_registry_name,
    resolve_upload_urls, warn_on_cache_gc,
};
use crate::registry_ops::git::{commit_registry, refresh_registry_object_store};
use crate::registry_ops::signing::ResolvedSigningKey;
use crate::registry_ops::store_commands::resolve_cache_pointer_signing_key;
use anyhow::{Context, Result};
use aos_cli_ui::output::{OutputMode, Printer};
use aos_registry_client::config::ApmConfig;

/// Dispatches static cache generation and upload operations.
///
/// # Errors
///
/// Returns an error when registry selection, signing, cache generation,
/// committed cache configuration, or upload operations fail.
pub async fn run_cache(
    config: &ApmConfig,
    command: &CacheCommand,
    dry_run: bool,
    printer: &Printer,
) -> Result<()> {
    match command {
        CacheCommand::Generate(args) => cache_generate(config, args, dry_run, printer).await,
        CacheCommand::Gc {
            registry,
            max_age,
            dry_run: gc_dry_run,
        } => cache_gc(
            config,
            registry.as_deref(),
            *max_age,
            dry_run || *gc_dry_run,
            printer,
        ),
    }
}

async fn cache_generate(
    config: &ApmConfig,
    args: &crate::commands::CacheGenerateArgs,
    dry_run: bool,
    printer: &Printer,
) -> Result<()> {
    let crate::commands::CacheGenerateArgs {
        output,
        key,
        registry_key,
        registry_key_id,
        cache_url,
        upload_urls,
        auth,
        priority,
        no_commit,
        registry,
        jobs,
        no_skip,
    } = args;
    let registry_name = resolve_registry_name(config, registry.as_deref())?;
    let dir = config.scope.registries_path().join(&registry_name);
    let upload_urls = resolve_upload_urls(config, &registry_name, upload_urls);
    let output = output
        .clone()
        .unwrap_or_else(|| config.registry_cache_path(&registry_name));
    if dry_run {
        if printer.mode() == OutputMode::Json {
            printer.json(&serde_json::json!({
                "action": "cache_generate",
                "dry_run": true,
                "registry": registry_name,
                "output_dir": output.to_string_lossy().to_string(),
                "cache_url": cache_url.as_deref(),
                "priority": priority,
                "upload_urls": upload_urls,
                "uploaded": false,
                "cache_pointer_updated": false,
                "committed": false,
            }));
        } else {
            printer.info(&format!(
                "Would generate the static cache for {registry_name} in {}",
                output.display(),
            ));
        }
        return Ok(());
    }
    let upload_auth =
        auth.auth_options_with_config(registry_upload_auth_config(config, &registry_name));
    let membership = if upload_urls.is_empty() || *no_skip {
        None
    } else {
        Some(
            HeadMembership::from_urls(&upload_urls, &upload_auth)
                .await
                .context("creating remote cache membership checker")?,
        )
    };
    let report = nixcache::generate_static_cache(
        &dir,
        &output,
        &nixcache::StaticCacheOptions {
            key_path: key.as_deref(),
            priority: *priority,
            jobs: *jobs,
            membership: membership.as_ref(),
            no_skip: *no_skip,
            seed_cache: None,
        },
        printer,
    )
    .await?;

    printer.success(&format!(
        "Generated static cache: {} narinfos, {} NARs ({} reused) in {}",
        report.narinfos,
        report.nars,
        report.local_reused,
        report.output_dir.display(),
    ));

    if !upload_urls.is_empty() {
        nixcache::upload_static_cache_to_all(
            &output,
            &upload_urls,
            &upload_auth,
            &report.root_hashes,
            *no_skip,
            printer,
        )
        .await?;
    }

    let mut cache_pointer_updated = false;
    let mut committed = false;
    if let Some(cache_url) = cache_url
        && nixcache::upsert_registry_cache(&dir, cache_url, *priority)?
    {
        cache_pointer_updated = true;
        printer.info(&format!("Updated registry.toml [caches] -> {cache_url}"));
        if !*no_commit {
            let signing_key = resolve_cache_pointer_signing_key(
                config,
                &dir,
                &registry_name,
                registry_key.as_deref(),
                registry_key_id.as_deref(),
            )?;
            commit_registry(
                &dir,
                "registry: update static cache pointer",
                signing_key.as_ref().map(ResolvedSigningKey::path),
            )?;
            refresh_registry_object_store(&dir)
                .context("refreshing dumb-HTTP object store after cache update")?;
            committed = true;
        }
    }

    if printer.mode() == OutputMode::Json {
        printer.json(&serde_json::json!({
            "action": "cache_generate",
            "registry": registry_name,
            "output_dir": report.output_dir.to_string_lossy().to_string(),
            "paths": report.paths,
            "narinfos": report.narinfos,
            "nars": report.nars,
            "local_reused": report.local_reused,
            "remote_skipped": report.remote_skipped,
            "root_hashes": report.root_hashes,
            "cache_url": cache_url.as_deref(),
            "priority": priority,
            "upload_urls": upload_urls,
            "uploaded": !upload_urls.is_empty(),
            "cache_pointer_updated": cache_pointer_updated,
            "committed": committed,
        }));
    }

    warn_on_cache_gc(
        &dir,
        &output,
        registry_cache_max_age_days(config, &registry_name),
        printer,
    );

    Ok(())
}

fn cache_gc(
    config: &ApmConfig,
    registry: Option<&str>,
    max_age: Option<u64>,
    dry_run: bool,
    printer: &Printer,
) -> Result<()> {
    let registry_name = resolve_registry_name(config, registry)?;
    let output = config.registry_cache_path(&registry_name);
    let registry_dir = config.scope.registries_path().join(&registry_name);
    let max_age_days =
        max_age.unwrap_or_else(|| registry_cache_max_age_days(config, &registry_name));
    let collection = crate::registry::staging::LocalStageStore::open_read_only(&registry_dir)?
        .gc_cache(&output, max_age_days, dry_run)?;
    let report = collection.cache;
    let objects = collection.objects;
    let generated = collection.generated;
    if printer.mode() == OutputMode::Json {
        printer.json(&serde_json::json!({
            "action": "cache_gc",
            "registry": registry_name,
            "cache_dir": output.to_string_lossy().to_string(),
            "max_age_days": max_age_days,
            "dry_run": dry_run,
            "candidates": report.candidates,
            "deleted_files": report.deleted_files,
            "deleted_bytes": report.deleted_bytes,
            "deleted_bytes_human": format_size(report.deleted_bytes),
            "hashes": report.hashes,
            "stage_object_candidates": objects.candidates,
            "stage_objects_deleted": objects.deleted_files,
            "stage_object_bytes_deleted": objects.deleted_bytes,
            "stage_object_digests": objects.digests,
            "stage_generated_candidates": generated.candidates,
            "stage_generated_deleted_revisions": generated.deleted_revisions,
            "stage_generated_deleted_files": generated.deleted_files,
            "stage_generated_deleted_bytes": generated.deleted_bytes,
            "stage_generated_revisions": generated.revisions,
        }));
    } else if dry_run {
        printer.info(&format!(
            "Would delete {} staged cache pair(s) older than {max_age_days} day(s) from {}.",
            report.candidates,
            output.display(),
        ));
        printer.info(&format!(
            "Would delete {} unreferenced candidate object(s) beyond the 24-hour grace period.",
            objects.candidates,
        ));
        printer.info(&format!(
            "Would delete {} retired generated candidate directory(s).",
            generated.candidates,
        ));
    } else {
        printer.success(&format!(
            "Deleted {} staged cache file(s) ({}) from {}.",
            report.deleted_files,
            format_size(report.deleted_bytes),
            output.display(),
        ));
        printer.success(&format!(
            "Deleted {} unreferenced candidate object(s) ({}).",
            objects.deleted_files,
            format_size(objects.deleted_bytes),
        ));
        printer.success(&format!(
            "Deleted {} retired generated candidate directory(s).",
            generated.deleted_revisions,
        ));
    }
    Ok(())
}
