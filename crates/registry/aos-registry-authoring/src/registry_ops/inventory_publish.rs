//! Atomic ordinary-package publication from one evaluated Nix inventory.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use aos_cli_ui::output::Printer;

use super::git::{
    commit_registry_paths, current_git_head, refresh_registry_object_store, reset_worktree_to_tree,
    status_entries, untracked_files,
};
use super::native_artifacts::publish_native_artifacts;
use super::provenance::resolve_package_provenance_signer;
use super::publication_inventory::{evaluate_package, publication_group};
use super::publish::{
    CanonicalNamedOutput, PublishRequest, RegistryPublishLock, RegistryPublishTarget,
    ensure_writable_registry_clone, publish_canonical_named_output, publish_to_registry_directory,
};
use super::signing::resolve_producer_signing_key;
use super::store_paths::{
    StoreQueries, resolve_publish_platform, validate_store_path_release_policy,
};
use aos_registry_client::config::ApmConfig;
use aos_registry_client::registry::store;
use aos_registry_format::consumer::validate_registry_name;

pub(super) async fn publish_evaluated_package(
    config: &ApmConfig,
    registry_dir: &Path,
    registry_name: &str,
    request: &PublishRequest<'_>,
    printer: &Printer,
) -> Result<()> {
    validate_ordinary_publish_request(request)?;
    validate_registry_name(registry_name)?;
    ensure_writable_registry_clone(registry_name, registry_dir)?;

    let store = StoreQueries::new();
    let info = store.introspect(request.store_path)?;
    validate_store_path_release_policy(&store, &info)?;
    let platform = resolve_publish_platform(&info.path, request.platform_override)?;
    let (inventory, package) = evaluate_package(&info.path, &platform)?;
    let packages = publication_group(&inventory, &package)?;
    let publication = package
        .publication
        .as_ref()
        .context("selected evaluated package lacks publication metadata")?;

    let signing_key = resolve_producer_signing_key(
        config,
        registry_dir,
        registry_name,
        request.key,
        request.key_id,
    )?;
    let mut provenance_signer = resolve_package_provenance_signer(
        registry_dir,
        registry_name,
        Some(&signing_key),
        request.key_id,
    )?;

    let _publish_lock = RegistryPublishLock::acquire(registry_dir)?;
    require_clean_publication_tree(registry_dir)?;
    let internal_printer = Printer::new(0, true, false);
    let target = RegistryPublishTarget {
        config,
        dir: registry_dir,
        name: registry_name,
        store: &store,
        printer: &internal_printer,
    };

    if let Err(error) = stage_evaluated_package_group(
        &target,
        &packages,
        &platform,
        request,
        &mut provenance_signer,
    )
    .await
    {
        rollback_publication_tree(registry_dir)?;
        return Err(error.context("publishing the evaluated package transaction"));
    }

    let staged_paths = [
        registry_dir.join("packages"),
        registry_dir.join(store::STORE_DIR),
        registry_dir.join("provenance"),
        registry_dir.join("transparency"),
    ];
    let default_message = format!(
        "publish {} {} ({platform})",
        package.name, publication.version
    );
    let commit_message = request.message.unwrap_or(&default_message);
    if let Err(error) = commit_registry_paths(
        registry_dir,
        commit_message,
        &staged_paths,
        Some(signing_key.path()),
    ) {
        rollback_publication_tree(registry_dir)?;
        return Err(error.context("committing the evaluated package transaction"));
    }
    refresh_registry_object_store(registry_dir)?;

    emit_evaluated_publish_output(
        printer,
        registry_name,
        registry_dir,
        &package,
        publication,
        &platform,
        &info.path,
    )
}

fn validate_ordinary_publish_request(request: &PublishRequest<'_>) -> Result<()> {
    if request.name_override.is_some()
        || request.version_override.is_some()
        || request.description.is_some()
        || request.homepage.is_some()
        || request.license.is_some()
        || request.maintainer.is_some()
        || request.source_drv.is_some()
    {
        bail!(
            "ordinary package publication takes name, version, documentation, and source identity from evaluated Nix metadata; manual metadata flags are valid only with --sysroot"
        );
    }
    if request.no_commit {
        bail!(
            "ordinary package publication is an atomic signed commit; --no-commit is valid only with --sysroot"
        );
    }
    Ok(())
}

async fn stage_evaluated_package_group(
    target: &RegistryPublishTarget<'_>,
    packages: &[aos_release_format::inventory::DerivationPackage],
    platform: &str,
    request: &PublishRequest<'_>,
    provenance_signer: &mut dyn crate::provenance::ProvenanceSigner,
) -> Result<()> {
    for package in packages {
        let publication = package
            .publication
            .as_ref()
            .context("subpackage lacks evaluated publication metadata")?;
        let maintainer = publication.maintainers.join(", ");
        let primary = package
            .outputs
            .iter()
            .find(|output| output.name == "out")
            .context("subpackage lacks a primary payload")?;
        let subpackage_request = PublishRequest {
            store_path: &primary.store_path,
            name_override: Some(&package.name),
            version_override: Some(&publication.version),
            platform_override: Some(platform),
            description: Some(&publication.description),
            homepage: publication.homepage.as_deref(),
            license: Some(&publication.license_expression),
            maintainer: Some(&maintainer),
            sysroot: false,
            previous: request.previous,
            source_drv: Some(&package.derivation),
            image_payload_paths: &[],
            image_disk_paths: &[],
            image_info_paths: &[],
            image_formats: &[],
            image_contract_schemas: &[],
            bless: request.bless,
            no_ca: request.no_ca,
            no_commit: true,
            message: None,
            key: None,
            key_id: None,
            registry: None,
        };
        publish_to_registry_directory(target, &subpackage_request, Some(provenance_signer)).await?;

        for output in package.outputs.iter().filter(|output| output.name != "out") {
            let named_output = CanonicalNamedOutput {
                dir: target.dir,
                registry: target.name,
                store_path: &output.store_path,
                package: &package.name,
                version: &publication.version,
                platform,
                output: &output.name,
            };
            publish_canonical_named_output(&named_output, target.store, target.printer)?;
        }

        publish_native_artifacts(target.dir, package, platform, target.store, target.printer)?;
        for output in &package.outputs {
            super::output_evidence::publish_output_evidence(
                &super::output_evidence::OutputEvidenceTarget {
                    directory: target.dir,
                    registry: target.name,
                    coordinate: super::PackageCoordinate {
                        name: &package.name,
                        version: &publication.version,
                        platform,
                    },
                    output: &output.name,
                },
                provenance_signer,
                target.store,
            )
            .await?;
        }
    }

    Ok(())
}

fn emit_evaluated_publish_output(
    printer: &Printer,
    registry_name: &str,
    registry_dir: &Path,
    package: &aos_release_format::inventory::DerivationPackage,
    publication: &aos_release_format::inventory::PackagePublicationMetadata,
    platform: &str,
    store_path: &str,
) -> Result<()> {
    if printer.json_if_active(&serde_json::json!({
        "action": "publish",
        "authority": "evaluated-derivation-inventory",
        "registry": registry_name,
        "package": package.name,
        "version": publication.version,
        "platform": platform,
        "store_path": store_path,
        "outputs": package.outputs,
        "subpackages": publication.output_packages,
        "deployment": package.deployment,
        "module_documentation": package.module_documentation,
        "committed": true,
        "head": current_git_head(registry_dir)?,
    })) {
        return Ok(());
    }
    printer.success(&format!(
        "Published authenticated package {} {} ({platform}){}",
        package.name,
        publication.version,
        if package.deployment.is_some() {
            " with its native module artifacts"
        } else {
            ""
        }
    ));
    Ok(())
}

fn require_clean_publication_tree(dir: &Path) -> Result<()> {
    if !status_entries(dir)?.is_empty() {
        bail!("atomic package publication requires a clean registry authoring tree");
    }
    Ok(())
}

fn rollback_publication_tree(dir: &Path) -> Result<()> {
    reset_worktree_to_tree(dir, "HEAD")
        .context("restoring tracked registry files after failed publication")?;
    let untracked = untracked_files(dir)?;
    let mut parents = Vec::new();
    for relative in untracked.iter().map(Path::new).filter(|relative| {
        ["packages", "store", "provenance", "transparency"]
            .iter()
            .any(|root| relative.starts_with(root))
    }) {
        let path = dir.join(relative);
        fs::remove_file(&path)
            .with_context(|| format!("removing partial publication file {}", path.display()))?;
        if let Some(parent) = path.parent() {
            parents.push(parent.to_path_buf());
        }
    }
    parents.sort_by_key(|path| std::cmp::Reverse(path.components().count()));
    parents.dedup();
    for parent in parents {
        remove_empty_ancestors(dir, parent)?;
    }
    Ok(())
}

fn remove_empty_ancestors(root: &Path, mut path: PathBuf) -> Result<()> {
    let relative = path
        .strip_prefix(root)
        .with_context(|| format!("publication path {} escaped registry root", path.display()))?;
    let top_level = relative
        .components()
        .next()
        .context("publication path has no registry-relative component")?;
    let boundary = root.join(top_level.as_os_str());
    while path != boundary {
        match fs::remove_dir(&path) {
            Ok(()) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::NotFound | ErrorKind::DirectoryNotEmpty
                ) =>
            {
                break;
            }
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("removing empty directory {}", path.display()));
            }
        }
        let Some(parent) = path.parent() else {
            break;
        };
        path = parent.to_path_buf();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::TempDir;

    use super::{require_clean_publication_tree, rollback_publication_tree};
    use crate::registry_ops::test_support::init_authoring_clone;

    #[test]
    fn failed_transaction_restores_its_clean_authoring_tree() {
        let registry = TempDir::new().unwrap();
        init_authoring_clone(registry.path());
        fs::create_dir_all(registry.path().join("packages/d")).unwrap();
        let package = registry.path().join("packages/d/demo.toml");
        fs::write(&package, b"original\n").unwrap();
        crate::testutil::git(registry.path(), &["add", "packages/d/demo.toml"]);
        crate::testutil::git(registry.path(), &["commit", "-m", "package fixture"]);
        require_clean_publication_tree(registry.path()).unwrap();

        fs::write(&package, b"partial\n").unwrap();
        fs::create_dir_all(registry.path().join("store/aa")).unwrap();
        fs::write(registry.path().join("store/aa/new"), b"partial").unwrap();
        fs::create_dir_all(registry.path().join("provenance/d/demo")).unwrap();
        fs::write(
            registry.path().join("provenance/d/demo/partial.jsonl"),
            b"partial",
        )
        .unwrap();

        rollback_publication_tree(registry.path()).unwrap();

        assert_eq!(fs::read(&package).unwrap(), b"original\n");
        assert!(registry.path().join("packages").is_dir());
        assert!(!registry.path().join("store/aa/new").exists());
        assert!(
            !registry
                .path()
                .join("provenance/d/demo/partial.jsonl")
                .exists()
        );
        require_clean_publication_tree(registry.path()).unwrap();
    }
}
