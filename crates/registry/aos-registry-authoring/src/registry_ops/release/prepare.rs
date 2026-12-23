//! Release tree preparation, composed cache publishing, and TUF metadata signing.

use super::*;

const MAX_REGISTRY_TOML_BYTES: usize = 4 * 1024 * 1024;

/// Executes the release workflow against a registry directory.
///
/// Under an exclusive release lock, this: rejects up front a release whose
/// tag already exists (unless `resume`), so a doomed release fails before any
/// mutating work; optionally commits a canonical container sidecar and
/// publishes `--store-path` (whose package version comes from the store path,
/// independent of the release tag); optionally commits a `registry.toml`
/// cache pointer; creates the signed semver release
/// tag at HEAD (or reuses an existing tag there when `resume` is set);
/// generates the release pack artifacts under `.git/releases/<version>/` — a
/// full pack for major/minor releases plus zstd-compressed thin deltas from
/// the prior releases selected by the delta scheme; optionally generates the
/// static Nix cache; initializes or advances the rollout channel; and
/// uploads the static origin files. The dumb-HTTP object store is
/// refreshed after each ref-moving step. With `dry_run`, the plan is
/// printed and nothing is modified.
///
/// Returns a [`ReleaseReport`] describing the produced artifacts.
///
/// # Errors
///
/// Fails when the option combination is invalid (`--init-channel` or
/// partition selectors without `--channel`, cache flags without a publishing
/// destination or store roots); when another publisher holds the release
/// lock; when the working tree is dirty; when the tag or pack artifacts
/// already exist without `resume` (or the tag exists at a different commit);
/// or when pack generation, cache generation, channel updates, or uploads
/// fail.
pub async fn release_registry_tree(
    dir: &Path,
    registry_name: &str,
    options: &ReleaseTreeOptions,
    printer: &Printer,
) -> Result<ReleaseReport> {
    prepare_release_registry_tree(dir, registry_name, options, true, printer).await
}

pub(super) async fn prepare_release_registry_tree(
    dir: &Path,
    registry_name: &str,
    options: &ReleaseTreeOptions,
    publish_origin: bool,
    printer: &Printer,
) -> Result<ReleaseReport> {
    if options.dry_run {
        validate_release_options(options)?;
        if printer.mode() == OutputMode::Json {
            printer.json(&release_result_json(
                "planned",
                registry_name,
                dir,
                options,
                &ReleaseReport::default(),
            ));
        } else {
            print_release_plan(dir, registry_name, options, printer);
        }
        return Ok(ReleaseReport::default());
    }

    let _lock = ReleaseLock::acquire(dir)?;
    objectstore::assert_sha256(dir)?;
    ensure_release_worktree_clean(dir)?;
    ensure_release_tag_available(dir, &options.version, options.resume)?;
    let base_commit = current_git_head(dir)?;
    let predecessor_commit = if existing_release_tag_commit(dir, &options.version)?.is_none() {
        crate::registry::release::RegistryReleaseLifecycle::prepare_lineage(dir, &options.version)?
    } else {
        None
    };
    let effective_options = composed_cache_options(dir, options)?;
    let options = &effective_options;
    validate_release_options(options)?;
    attach_container_release(dir, registry_name, options, printer)?;

    let already_signed = existing_release_tag_commit(dir, &options.version)?.is_some();
    if !already_signed && let Some(publish) = &options.store_publish {
        publish_release_store_path(publish, dir, printer).await?;
    }

    // Publishing cache unit (§9): generate into the internal staging dir, push
    // the cache bytes, and only then commit the advertising pointer. A failed
    // upload aborts the release here with no tag and no `[caches]` change; a
    // committed pointer lands before the tag so it is part of the snapshot.
    let (cache_report, cache_pointer_updated) = if !already_signed && options.should_publish_cache()
    {
        publish_release_cache(dir, options, publish_origin, printer).await?
    } else {
        (None, false)
    };

    let release_tag_exists = existing_release_tag_commit(dir, &options.version)?.is_some();
    if !release_tag_exists {
        write_tuf_release_metadata(dir, registry_name, options, printer)?;
    } else if options.resume {
        printer.info(&format!(
            "Release tag {} already exists; leaving committed TUF metadata unchanged.",
            options.version,
        ));
    }

    let artifacts = finalize_or_resume_release_artifacts(
        dir,
        registry_name,
        options,
        release_tag_exists,
        &base_commit,
        predecessor_commit,
        printer,
    )
    .await?;

    let mut report = ReleaseReport {
        full_pack: artifacts.full_pack,
        full_packs: artifacts.full_packs,
        deltas: artifacts.deltas,
        cache_pointer_updated,
        cache: cache_report,
        ..ReleaseReport::default()
    };

    report.channel_partitions = update_release_channel(dir, options, printer)?;

    // Static git origin last: objects, refs, channel payloads, and the
    // committed cache pointer. Cache bytes, when any, were already uploaded
    // above, so this call carries the git surface only (`cache_dir = None`).
    if publish_origin && !options.upload_urls.is_empty() {
        let (files, bytes) = upload_release_origin(dir, options, printer).await?;
        report.uploaded_files = Some(files);
        report.uploaded_bytes = Some(bytes);
    }

    if publish_origin {
        printer.success(&format!("Released {registry_name} {}.", options.version));
    } else {
        printer.info(&format!(
            "Prepared signed candidate {registry_name} {}.",
            options.version
        ));
    }
    if publish_origin && printer.mode() == OutputMode::Json {
        printer.json(&release_result_json(
            "released",
            registry_name,
            dir,
            options,
            &report,
        ));
    }
    if publish_origin && let Some(cache) = &report.cache {
        warn_on_cache_gc(dir, &cache.output_dir, options.cache_max_age_days, printer);
    }
    Ok(report)
}

async fn publish_release_cache(
    dir: &Path,
    options: &ReleaseTreeOptions,
    publish_origin: bool,
    printer: &Printer,
) -> Result<(Option<nixcache::StaticCacheReport>, bool)> {
    let membership = if options.no_skip || !publish_origin {
        None
    } else {
        Some(
            HeadMembership::from_urls(&options.upload_urls, &options.upload_auth)
                .await
                .context("creating remote cache membership checker")?,
        )
    };
    let generated = nixcache::generate_static_cache(
        dir,
        &options.cache_dir,
        &nixcache::StaticCacheOptions {
            key_path: options.cache_key.as_deref(),
            priority: options.cache_priority,
            jobs: options.jobs,
            membership: membership.as_ref(),
            no_skip: options.no_skip,
            seed_cache: None,
        },
        printer,
    )
    .await?;
    printer.success(&format!(
        "Generated static cache: {} narinfos, {} NARs ({} reused, {} remote-skipped) in {}",
        generated.narinfos,
        generated.nars,
        generated.local_reused,
        generated.remote_skipped,
        generated.output_dir.display(),
    ));

    // Cache bytes first (NARs, then member narinfos, then root narinfos).
    // On failure the `?` aborts before any tag or pointer exists.
    if publish_origin {
        nixcache::upload_static_cache_to_all(
            &options.cache_dir,
            &options.upload_urls,
            &options.upload_auth,
            &generated.root_hashes,
            options.no_skip,
            printer,
        )
        .await?;
    }

    // Advertise only when at least one narinfo is present on the
    // destinations — freshly uploaded (`narinfos`) or already there
    // (`remote_skipped`). Never advertise an empty or unpublished cache.
    let mut cache_pointer_updated = false;
    if let Some(cache_url) = &options.cache_url
        && generated.narinfos + generated.remote_skipped > 0
        && nixcache::upsert_registry_cache(dir, cache_url, options.cache_priority)?
    {
        cache_pointer_updated = true;
        printer.info(&format!("Updated registry.toml [caches] -> {cache_url}"));
    }

    Ok((Some(generated), cache_pointer_updated))
}

async fn finalize_or_resume_release_artifacts(
    dir: &Path,
    registry_name: &str,
    options: &ReleaseTreeOptions,
    release_tag_exists: bool,
    base_commit: &str,
    predecessor_commit: Option<String>,
    printer: &Printer,
) -> Result<crate::registry::release::RegistryReleaseArtifacts> {
    if release_tag_exists {
        let head = current_git_head(dir)?;
        ensure_resumed_release_tag(dir, options, &head, printer)?;
        return crate::registry::release::RegistryReleaseLifecycle::complete_signed_release(
            dir,
            &options.version,
            true,
            printer,
        )
        .await;
    }

    use crate::registry::release::{
        KeyPathRegistryObjectSigner, PreparedRegistryRelease, RegistryCommitIdentity,
        RegistryReleaseArtifacts, RegistryReleaseLifecycle,
    };

    let plan_digest = format!(
        "sha256:{}",
        hex::encode(Sha256::digest(
            format!(
                "apr.registry-release/v1\0{registry_name}\0{}\0{base_commit}",
                options.version
            )
            .as_bytes()
        ))
    );
    let prepared = PreparedRegistryRelease::from_authored_tree(
        dir,
        registry_name,
        &options.version.to_string(),
        &plan_digest,
        base_commit,
        predecessor_commit,
    )?;
    let trust_key = derive_trust_key(registry_name, &options.signing_key)?;
    let key_id = tuf_signing_key_id(dir, &trust_key)?;
    let mut signer = KeyPathRegistryObjectSigner::new(
        dir,
        registry_name,
        Path::new(&options.signing_key),
        &key_id,
    )?;
    let dir_owned = dir.to_path_buf();
    let identity = tokio::task::spawn_blocking(move || -> Result<RegistryCommitIdentity> {
        let repository = git2::Repository::open(&dir_owned)?;
        let signature = git2_identity(&repository)?;
        Ok(RegistryCommitIdentity {
            name: signature
                .name()
                .context("registry author identity lacks a name")?
                .to_string(),
            email: signature
                .email()
                .context("registry author identity lacks an email")?
                .to_string(),
            unix_seconds: signature.when().seconds(),
            offset_minutes: signature.when().offset_minutes(),
        })
    })
    .await
    .context("joining registry author identity task")??;
    let finalized =
        RegistryReleaseLifecycle::finalize_prepared(&prepared, &identity, &mut signer).await?;
    Ok(RegistryReleaseArtifacts {
        full_pack: finalized.full_pack,
        full_packs: finalized.full_packs,
        deltas: finalized.deltas,
    })
}

fn update_release_channel(
    dir: &Path,
    options: &ReleaseTreeOptions,
    printer: &Printer,
) -> Result<Option<usize>> {
    let Some(channel) = &options.channel else {
        return Ok(None);
    };
    let partitions = if options.init_channel {
        channel_init_dir(
            dir,
            channel,
            &options.version,
            &options.signing_key,
            printer,
        )?
    } else {
        channel_advance_dir(
            dir,
            channel,
            &options.version,
            options.count,
            options.partitions.as_deref(),
            &options.signing_key,
            printer,
        )?
    };
    Ok(Some(partitions))
}

async fn upload_release_origin(
    dir: &Path,
    options: &ReleaseTreeOptions,
    printer: &Printer,
) -> Result<(usize, u64)> {
    let surface = crate::registry::release::collect_static_surface(dir)?;
    let upload = crate::registry::release::RegistryReleaseLifecycle::upload(
        dir,
        &surface,
        &options.upload_urls,
        &options.upload_auth,
        options.no_skip,
        printer,
    )
    .await?;
    printer.success(&format!(
        "Uploaded {} static origin file(s) ({}).",
        upload.files,
        format_size(upload.bytes),
    ));
    Ok((upload.files, upload.bytes))
}

/// Resolves cache policy against the complete composed candidate catalog.
pub(super) fn composed_cache_options(
    directory: &Path,
    options: &ReleaseTreeOptions,
) -> Result<ReleaseTreeOptions> {
    let mut effective = options.clone();
    effective.has_store_roots |= nixcache::registry_has_store_roots(directory)?;
    if !effective.cache_url_explicit && effective.has_store_roots {
        let registry_toml_path = directory.join("registry.toml");
        let root: aos_registry_format::manifest::RegistryRootConfig =
            toml::from_str(&aos_fs::read_regular_to_string(
                &registry_toml_path,
                aos_fs::RegularReadOptions::nofollow(MAX_REGISTRY_TOML_BYTES),
            )?)?;
        if let Some(primary) = root.cache_entries().first() {
            effective.cache_url = Some(primary.url.clone());
        }
    }
    if effective.cache_url.is_none() {
        effective.cache_url = resolve_effective_release_cache_url(
            None,
            &effective.upload_urls,
            effective.has_store_roots,
        )?;
    }
    Ok(effective)
}

pub(super) fn write_tuf_release_metadata(
    dir: &Path,
    registry_name: &str,
    options: &ReleaseTreeOptions,
    printer: &Printer,
) -> Result<bool> {
    let tuf_signing_keys = if options.tuf_signing_keys.is_empty() {
        let trust_key = derive_trust_key(registry_name, &options.signing_key)?;
        vec![tuf::MetadataSigningKey {
            key_id: tuf_signing_key_id(dir, &trust_key)?,
            key_path: PathBuf::from(&options.signing_key),
            key: trust_key,
            role_key: true,
        }]
    } else {
        options.tuf_signing_keys.clone()
    };
    let changed = tuf::write_release_metadata_worktree(
        dir,
        registry_name,
        &options.version,
        &tuf_signing_keys,
    )?;
    if changed {
        printer.success("Updated TUF release metadata.");
    }
    Ok(changed)
}

pub(super) fn tuf_signing_key_id(dir: &Path, trust_key: &str) -> Result<String> {
    if let Some(roster) = keys::load_keys_toml(dir)?
        && let Some(entry) = roster.active.iter().find(|entry| entry.key == trust_key)
    {
        return Ok(entry.id.clone());
    }
    let (_registry, _algorithm, public_key) = parse_signing_key(trust_key)?;
    Ok(format!("key-{}", key_fingerprint(&public_key)))
}

pub(super) fn resolve_tuf_metadata_signing_keys(
    config: &ApmConfig,
    dir: &Path,
    registry_name: &str,
    primary: &ResolvedSigningKey,
    rotate_from: Option<&Path>,
) -> Result<(Vec<ResolvedSigningKey>, Vec<tuf::MetadataSigningKey>)> {
    let primary_trust_key = derive_trust_key(registry_name, primary.path())?;
    let primary_key = tuf::MetadataSigningKey {
        key_id: tuf_signing_key_id(dir, &primary_trust_key)?,
        key_path: PathBuf::from(primary.path()),
        key: primary_trust_key.clone(),
        role_key: true,
    };
    let mut metadata_keys = vec![primary_key];
    let mut owners = Vec::new();

    // An operator rotating the root signing key supplies the previous root key
    // explicitly with `--rotate-from`; it co-signs the new root so the
    // previous-root-role authorization check accepts the transition. It is not
    // a member of the new root policy (role_key=false). Its id must be a key id
    // in the *current* (previous) root role, matched by public key — a freshly
    // derived id would not satisfy the previous-root authorization check.
    if let Some(rotate_from) = rotate_from {
        let rotate_from_str = rotate_from.to_str().ok_or_else(|| {
            anyhow::anyhow!(
                "--rotate-from path is not valid UTF-8: {}",
                rotate_from.display()
            )
        })?;
        let rotate_public = derive_trust_key(registry_name, rotate_from_str)?;
        if rotate_public == primary_trust_key {
            bail!(
                "--rotate-from key is the same as the release signing key; \
                 omit --rotate-from when not rotating the root key"
            );
        }
        let previous_key_id = aos_registry_client::registry::tuf::worktree_root_role_keys(dir)?
            .into_iter()
            .find(|(_, public)| *public == rotate_public)
            .map(|(key_id, _)| key_id)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "--rotate-from key is not a current root-role key; \
                     pass the previous root key being rotated away from"
                )
            })?;
        metadata_keys.push(tuf::MetadataSigningKey {
            key_id: previous_key_id,
            key_path: rotate_from.to_path_buf(),
            key: rotate_public,
            role_key: false,
        });
    }

    let Some(roster) = keys::load_keys_toml(dir)? else {
        return Ok((owners, metadata_keys));
    };
    let Some(registry_config) = registry_config_by_name(config, registry_name) else {
        return Ok((owners, metadata_keys));
    };
    let active_key_ids = roster
        .active
        .iter()
        .map(|entry| entry.id.clone())
        .collect::<HashSet<_>>();
    for entry in &roster.active {
        if metadata_keys.iter().any(|key| key.key == entry.key) {
            continue;
        }
        let Some(source) = registry_config.signing_keys.get(&entry.id) else {
            continue;
        };
        let resolved = resolve_signing_key_source(&entry.id, source)?;
        let trust_key = derive_trust_key(registry_name, resolved.path())?;
        if trust_key != entry.key {
            bail!(
                "configured private key for signing key id '{}' derives '{}', but keys.toml declares '{}'",
                entry.id,
                trust_key,
                entry.key,
            );
        }
        metadata_keys.push(tuf::MetadataSigningKey {
            key_id: entry.id.clone(),
            key_path: PathBuf::from(resolved.path()),
            key: trust_key,
            role_key: true,
        });
        owners.push(resolved);
    }
    for key_id in aos_registry_client::registry::tuf::worktree_root_role_key_ids(dir)? {
        if active_key_ids.contains(&key_id) || metadata_keys.iter().any(|key| key.key_id == key_id)
        {
            continue;
        }
        let Some(source) = registry_config.signing_keys.get(&key_id) else {
            continue;
        };
        let resolved = resolve_signing_key_source(&key_id, source)?;
        let trust_key = derive_trust_key(registry_name, resolved.path())?;
        if metadata_keys.iter().any(|key| key.key == trust_key) {
            owners.push(resolved);
            continue;
        }
        metadata_keys.push(tuf::MetadataSigningKey {
            key_id,
            key_path: PathBuf::from(resolved.path()),
            key: trust_key,
            role_key: false,
        });
        owners.push(resolved);
    }

    Ok((owners, metadata_keys))
}
