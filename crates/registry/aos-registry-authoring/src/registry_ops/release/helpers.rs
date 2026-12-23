//! Release option validation, plan rendering, container attachment, and Git tag checks.

use super::*;

/// Reject invalid `apr release` flag combinations before any work happens.
pub(super) fn validate_release_options(options: &ReleaseTreeOptions) -> Result<()> {
    match (&options.channel, options.init_channel) {
        (None, true) => bail!("--init-channel requires --channel"),
        (None, false) => {
            if options.count.is_some() || options.partitions.is_some() {
                bail!("--count and --partitions require --channel");
            }
        }
        (Some(_), true) => {
            if options.count.is_some() || options.partitions.is_some() {
                bail!("--init-channel cannot be combined with --count or --partitions");
            }
        }
        (Some(_), false) => {
            select_partitions_for_advance(
                options.count,
                options.partitions.as_deref(),
                &PartitionMap::new(),
                &options.version,
            )
            .map(|_| ())?;
        }
    }

    if !options.publishing() {
        if options.cache_url_explicit {
            bail!("--cache-url requires an upload destination");
        }
        if options.cache_key.is_some() {
            bail!("--cache-key signs published narinfos; it requires an upload destination");
        }
        if options.cache_priority_explicit {
            bail!("--cache-priority requires an upload destination");
        }
        if options.no_skip {
            bail!("--no-skip requires an upload destination");
        }
    } else if !options.has_store_roots {
        if options.cache_url_explicit
            || options.cache_key.is_some()
            || options.cache_priority_explicit
            || options.no_skip
        {
            bail!("cache flags require registry store paths when publishing");
        }
    } else if options.cache_url.is_none() {
        bail!(
            "publishing a release with store paths requires --cache-url unless exactly one upload URL is http(s)"
        );
    }
    Ok(())
}

pub(super) fn release_result_json(
    status: &str,
    registry_name: &str,
    dir: &Path,
    options: &ReleaseTreeOptions,
    report: &ReleaseReport,
) -> serde_json::Value {
    let channel = options.channel.as_ref().map(|channel| {
        serde_json::json!({
            "name": channel,
            "action": if options.init_channel { "init" } else { "advance" },
            "count": options.count,
            "partitions": options.partitions.as_deref(),
            "touched_partitions": report.channel_partitions,
        })
    });
    serde_json::json!({
        "action": "release",
        "status": status,
        "registry": registry_name,
        "directory": dir.to_string_lossy().to_string(),
        "version": options.version.to_string(),
        "dry_run": options.dry_run,
        "resume": options.resume,
        "cache_dir": options.cache_dir.to_string_lossy().to_string(),
        "cache_url": options.cache_url.as_deref(),
        "cache_url_explicit": options.cache_url_explicit,
        "cache_priority": options.cache_priority,
        "cache_priority_explicit": options.cache_priority_explicit,
        "has_store_roots": options.has_store_roots,
        "no_skip": options.no_skip,
        "cache": report.cache.as_ref().map(static_cache_report_json),
        "cache_pointer_updated": report.cache_pointer_updated,
        "upload_urls": &options.upload_urls,
        "uploaded_files": report.uploaded_files,
        "uploaded_bytes": report.uploaded_bytes,
        "uploaded_bytes_human": report.uploaded_bytes.map(format_size),
        "channel": channel,
        "full_pack": report.full_pack.as_deref(),
        "full_packs": &report.full_packs,
        "deltas": &report.deltas,
        "planned_steps": release_plan_steps_json(options),
    })
}

pub(super) fn static_cache_report_json(report: &nixcache::StaticCacheReport) -> serde_json::Value {
    serde_json::json!({
        "paths": report.paths,
        "narinfos": report.narinfos,
        "nars": report.nars,
        "local_reused": report.local_reused,
        "remote_skipped": report.remote_skipped,
        "root_hashes": report.root_hashes,
        "output_dir": report.output_dir.to_string_lossy().to_string(),
    })
}

pub(super) fn release_plan_steps_json(options: &ReleaseTreeOptions) -> Vec<&'static str> {
    let mut steps = vec!["ensure_clean_worktree"];
    if options.container_release.is_some() {
        steps.push("commit_container_release_sidecar");
    }
    if options.store_publish.is_some() {
        steps.push("publish_store_path");
    }
    // Cache bytes upload and pointer commit precede the tag so the pointer is
    // part of the released snapshot and a failed upload leaves no tag.
    if options.should_publish_cache() {
        steps.push("generate_static_cache");
        steps.push("upload_static_cache");
        steps.push("commit_cache_pointer");
    }
    steps.push("create_signed_release_tag");
    steps.push("generate_release_packs");
    if options.channel.is_some() {
        steps.push(if options.init_channel {
            "initialize_channel"
        } else {
            "publish_channel_pointer"
        });
    }
    if !options.upload_urls.is_empty() {
        steps.push("upload_static_origin");
    }
    steps
}

pub(super) fn print_release_plan(
    dir: &Path,
    registry_name: &str,
    options: &ReleaseTreeOptions,
    printer: &Printer,
) {
    printer.header("Release plan");
    printer.kv("Registry", registry_name);
    printer.kv("Directory", &dir.display().to_string());
    printer.kv("Release", &options.version.to_string());
    printer.plain("- ensure registry working tree is clean");
    if options.container_release.is_some() {
        printer.plain("- commit canonical containers/v1/index.json with the release signing key");
    }
    if options.store_publish.is_some() {
        printer.plain("- publish store path into release metadata");
    }
    if options.should_publish_cache() {
        printer.plain("- generate static Nix cache files");
        printer.plain("- upload cache NARs and narinfos to every destination");
        if let Some(cache_url) = &options.cache_url {
            printer.plain(&format!(
                "- commit registry.toml cache pointer {cache_url} once published"
            ));
        }
    }
    printer.plain("- create signed release tag if absent");
    printer.plain("- generate full pack and guaranteed compressed thin deltas");
    if let Some(channel) = &options.channel {
        let action = if options.init_channel {
            "initialize"
        } else {
            "advance"
        };
        printer.plain(&format!("- {action} channel {channel}"));
    }
    if !options.upload_urls.is_empty() {
        printer.plain("- upload static git origin (immutable objects first, refs last)");
    }
}

pub(super) fn attach_container_release(
    dir: &Path,
    registry_name: &str,
    options: &ReleaseTreeOptions,
    printer: &Printer,
) -> Result<()> {
    let Some(attachment) = &options.container_release else {
        return Ok(());
    };

    if let Some(tagged_commit) = existing_release_tag_commit(dir, &options.version)? {
        if !options.resume {
            bail!(
                "release tag {} already exists; container sidecar attachment requires --resume",
                options.version
            );
        }
        let head = current_git_head(dir)?;
        if tagged_commit != head {
            bail!(
                "release tag {} points at {}, but HEAD is {}; refusing to mutate a divergent resume",
                options.version,
                tagged_commit,
                head,
            );
        }
        let tagged_bytes = aos_registry_client::registry::repo::read_blob_at_blocking(
            dir,
            &tagged_commit,
            CONTAINER_RELEASE_SIDECAR_PATH,
        )?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "release tag {} does not contain {}; refusing container resume",
                options.version,
                CONTAINER_RELEASE_SIDECAR_PATH,
            )
        })?;
        if tagged_bytes != attachment.canonical_bytes {
            bail!(
                "release tag {} contains different {} bytes; refusing container resume",
                options.version,
                CONTAINER_RELEASE_SIDECAR_PATH,
            );
        }
        printer.info(&format!(
            "Release tag {} already contains the requested container sidecar; resuming.",
            options.version
        ));
        return Ok(());
    }

    let path = dir.join(CONTAINER_RELEASE_SIDECAR_PATH);
    if path.exists() {
        let existing_bytes =
            read_bounded_container_json(&path, "committed container release sidecar")?;
        if existing_bytes == attachment.canonical_bytes {
            let path_commit =
                log_commits(dir, None, Some(CONTAINER_RELEASE_SIDECAR_PATH), Some(1))?
                    .into_iter()
                    .next()
                    .map(|commit| commit.hash)
                    .unwrap_or_default();
            if path_commit.is_empty() {
                bail!(
                    "{} exists but is not committed; refusing container release retry",
                    CONTAINER_RELEASE_SIDECAR_PATH
                );
            }
            let committed_bytes = aos_registry_client::registry::repo::read_blob_at_blocking(
                dir,
                &path_commit,
                CONTAINER_RELEASE_SIDECAR_PATH,
            )?
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "commit {path_commit} does not contain {}; refusing container release retry",
                    CONTAINER_RELEASE_SIDECAR_PATH
                )
            })?;
            if committed_bytes != attachment.canonical_bytes {
                bail!(
                    "working-tree {} does not match its introducing commit {path_commit}",
                    CONTAINER_RELEASE_SIDECAR_PATH
                );
            }
            let trusted_key = derive_trust_key(registry_name, &options.signing_key)?;
            if !aos_registry_client::security::verify_commit_signature(
                dir,
                &path_commit,
                std::slice::from_ref(&trusted_key),
            )? {
                bail!(
                    "commit {path_commit} containing {} is not signed by the selected release key",
                    CONTAINER_RELEASE_SIDECAR_PATH
                );
            }
            printer.info(&format!(
                "Canonical container sidecar is already committed at {path_commit}; continuing release {}.",
                options.version
            ));
            return Ok(());
        }

        let existing = ContainerRelease::from_canonical_json(&existing_bytes)
            .context("validating the existing committed container sidecar before replacement")?;
        if existing.identity.release == attachment.release.identity.release {
            bail!(
                "committed {} has different bytes for release {}; refusing container release retry",
                CONTAINER_RELEASE_SIDECAR_PATH,
                options.version
            );
        }
    }

    let parent = path.parent().ok_or_else(|| {
        anyhow::anyhow!(
            "container release sidecar path has no parent: {}",
            path.display()
        )
    })?;
    fs::create_dir_all(parent)
        .with_context(|| format!("creating container release directory {}", parent.display()))?;
    aos_fs::write_atomic(
        &path,
        &attachment.canonical_bytes,
        aos_fs::AtomicWriteOptions::new().mode(0o644),
    )
    .with_context(|| format!("staging canonical container release {}", path.display()))?;
    printer.success(&format!(
        "Attached canonical container sidecar for release {}.",
        options.version
    ));
    Ok(())
}

/// Require a clean working tree before releasing; bare repositories pass
/// trivially.
pub(super) fn ensure_release_worktree_clean(dir: &Path) -> Result<()> {
    if is_bare_repo(dir)? {
        return Ok(());
    }
    if !status_entries(dir)?.is_empty() {
        bail!("registry working tree has uncommitted changes; commit them or use --store-path");
    }
    Ok(())
}

/// Requires the exact existing release tag at HEAD before resuming artifacts.
pub(super) fn ensure_resumed_release_tag(
    dir: &Path,
    options: &ReleaseTreeOptions,
    head: &str,
    printer: &Printer,
) -> Result<()> {
    if let Some(existing_commit) = existing_release_tag_commit(dir, &options.version)? {
        if options.resume && existing_commit == head {
            printer.info(&format!(
                "Release tag {} already exists at HEAD; resuming.",
                options.version
            ));
            return Ok(());
        }
        if existing_commit == head {
            bail!(
                "release tag {} already exists at HEAD; pass --resume to reuse it",
                options.version,
            );
        }
        bail!(
            "release tag {} already exists at {}, but HEAD is {}",
            options.version,
            existing_commit,
            head,
        );
    }

    bail!(
        "release tag {} disappeared before its artifacts resumed",
        options.version
    )
}

/// Return the commit an existing release tag points at, or `None` when no
/// tag exists; a non-tag ref carrying the release name is an error.
pub(super) fn existing_release_tag_commit(
    dir: &Path,
    version: &semver::Version,
) -> Result<Option<String>> {
    let tag = version.to_string();
    if rev_parse_optional(dir, &format!("{tag}^{{tag}}"))?.is_none() {
        if rev_parse_optional(dir, &format!("{tag}^{{commit}}"))?.is_some() {
            bail!("release name '{tag}' exists but is not an annotated tag object");
        }
        return Ok(None);
    }
    let commit = release_commit(dir, version)?;
    Ok(Some(commit))
}

/// Reject a release whose tag already exists, before any mutating work.
///
/// This is a best-effort preflight, not a lock. It runs before the store-path
/// publish and the static-cache generation/upload so that the common mistake —
/// re-using a version that is already released — fails fast and leaves the
/// registry untouched, instead of bailing only at tag-creation time after a
/// publish commit and a cache upload have already landed.
///
/// It is deliberately *not* sufficient on its own: the authoritative collision
/// check still happens in the shared prepared finalizer under the release lock.
/// A concurrent producer working from a different clone can create the same
/// tag after this check passes. That residual race resolves when the losing
/// producer pushes to the shared origin. Passing `resume` skips the preflight,
/// since resuming an interrupted release legitimately reuses an existing tag.
///
/// # Errors
///
/// Returns an error when `resume` is false and the release tag already exists,
/// or when probing the tag fails (for example, a non-annotated tag of the same
/// name).
pub(super) fn ensure_release_tag_available(
    dir: &Path,
    version: &semver::Version,
    resume: bool,
) -> Result<()> {
    if resume {
        return Ok(());
    }
    if let Some(existing) = existing_release_tag_commit(dir, version)? {
        bail!(
            "release tag {version} already exists at {existing}; choose an unused version or pass --resume to resume that release"
        );
    }
    Ok(())
}
