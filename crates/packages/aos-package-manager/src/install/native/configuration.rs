//! Acquires host-selected package modules before a single native transaction.
//!
//! Selection reads declared package names from the retained Nix fixed point.
//! Registry acquisition imports immutable inputs without changing live state;
//! complete evaluation and publication still use the ordinary coordinator.

use std::collections::BTreeSet;
use std::path::Path;

use anyhow::{Context as _, Result};
use aos_activation::adapter::CancellationToken;
use aos_cli_ui::output::Printer;

use crate::profile::{Generation, Profile};
use crate::resolve::ResolvedClosure;
use aos_deployment::evaluation::{Evaluation, HostPackageSelection};
use aos_deployment::store::temp_roots::TemporaryRoots;
use aos_deployment_format::input::EvaluationInput;
use aos_deployment_format::inventory::{InstalledPackageRecord, PackageInventoryDetails};
use aos_deployment_format::model::Deployment;
use aos_registry_client::config::ApmConfig;
use aos_registry_client::registry::{RegistrySet, store_path_hash};
use aos_registry_format::consumer::{CacheEntry, PackageMeta};

pub(crate) struct DescriptorApplyRequest<'a> {
    pub(crate) config: &'a ApmConfig,
    pub(crate) profile: &'a Profile,
    pub(crate) installed: &'a [InstalledPackageRecord],
    pub(crate) descriptor: EvaluationInput,
    pub(crate) baseline: Deployment,
    pub(crate) names: BTreeSet<String>,
    pub(crate) cancellation: &'a CancellationToken,
}

/// Publishes acquired host roots and authored sources in one generation.
///
/// The caller holds the profile mutation lock and has authenticated the supplied
/// baseline and every new source before entering this path.
pub(crate) fn apply_from_descriptor(
    request: DescriptorApplyRequest<'_>,
    printer: &Printer,
) -> Result<()> {
    let DescriptorApplyRequest {
        config,
        profile,
        installed,
        descriptor,
        baseline,
        names,
        cancellation,
    } = request;
    let packages = acquire(config, names, installed, printer)?;
    anyhow::ensure!(
        !cancellation.is_cancelled(),
        "host package acquisition cancelled"
    );
    let obsolete = Default::default();
    let prepared = super::prepare_with_inputs(
        &super::PrepareRequest {
            config,
            profile,
            registries: &packages.registries,
            installed,
            closures: &packages.closures,
            realized_modules: &packages.modules,
            obsolete: &obsolete,
            refresh_names: None,
        },
        super::PrepareInputs {
            runtime: None,
            base: Some((descriptor, baseline)),
            configured_names: &packages.names,
        },
    )?;
    let generation = profile.new_generation()?;
    stage(&generation, profile, installed, &packages, &prepared)?;
    crate::profile::merge::build_generation_fhs_tree(&generation, printer)?;
    prepared.commit(profile, &generation)
}

pub(super) struct ConfigurationPackages {
    pub(super) names: BTreeSet<String>,
    pub(super) registries: RegistrySet,
    pub(super) closures: Vec<ResolvedClosure>,
    pub(super) modules: Vec<(String, PackageMeta)>,
    // Acquisition roots remain live until the generation has durable custody.
    pub(super) _temporary_roots: Option<TemporaryRoots>,
}

pub(crate) fn host_package_selection(
    descriptor: &EvaluationInput,
    executable: &Path,
    cancellation: &CancellationToken,
) -> Result<HostPackageSelection> {
    let declarations = crate::native_deployment::retained_declarations(
        &descriptor.package_envelopes,
        descriptor.os_release.as_ref(),
        executable,
    )?;
    let evaluation = Evaluation {
        os_release: descriptor.os_release.clone(),
        os_requirements: declarations.os_requirements,
        package_releases: declarations.package_releases,
        nix_store: executable.into(),
        library: descriptor.library.clone(),
        scope: descriptor.scope.clone(),
        packages: descriptor.packages.clone(),
        module_requirements: descriptor
            .resolution_lock
            .as_ref()
            .map_or_else(Vec::new, |lock| lock.module_requirements()),
        configuration: descriptor
            .configuration
            .iter()
            .chain(&descriptor.runtime_configuration)
            .cloned()
            .collect(),
        retained_inputs: descriptor.supplemental_inputs.clone(),
        evaluation_input: None,
    };
    let scratch = tempfile::tempdir()?;
    evaluation.host_package_selection(scratch.path(), cancellation)
}

/// Returns an in-memory clone of `config` with `extra_caches` prepended in
/// declared priority order ahead of each registry's configured and committed
/// cache mirrors, without mutating `/etc/apm` or `/var/lib/apm/config`.
pub(crate) fn with_extra_caches(config: &ApmConfig, extra_caches: &[String]) -> ApmConfig {
    let mut effective = config.clone();
    if extra_caches.is_empty() {
        return effective;
    }

    let prepended: Vec<CacheEntry> = extra_caches
        .iter()
        .enumerate()
        .map(|(index, url)| CacheEntry {
            url: url.clone(),
            priority: u32::MAX.saturating_sub(u32::try_from(index).unwrap_or(u32::MAX)),
        })
        .collect();

    for (registry, _) in &mut effective.registries {
        let mut merged = prepended.clone();
        merged.append(&mut registry.caches);
        registry.caches = merged;
    }
    effective
}

pub(super) fn acquire(
    config: &ApmConfig,
    names: BTreeSet<String>,
    installed: &[InstalledPackageRecord],
    printer: &Printer,
) -> Result<ConfigurationPackages> {
    let missing = names
        .iter()
        .filter(|name| {
            !installed.iter().any(|entry| {
                entry
                    .apm
                    .as_ref()
                    .is_some_and(|package| &package.name == *name)
            })
        })
        .cloned()
        .collect::<Vec<_>>();
    let mut temporary_roots = None;
    let (registries, closures, modules) = if missing.is_empty() {
        (RegistrySet::new(Vec::new()), Vec::new(), Vec::new())
    } else {
        // The bridge is also invoked by synchronous boot helpers inside an
        // async process. Use a scoped worker rather than nest Tokio runtimes.
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()?;
                    runtime.block_on(async {
                        let cached = crate::install::load_registries(config);
                        let registries = match cached {
                            Ok(registries)
                                if crate::resolve::resolve_multiple(
                                    &registries,
                                    &missing,
                                    None,
                                )
                                .is_ok() =>
                            {
                                registries
                            }
                            _ => {
                                crate::update::run(config, None, printer)
                                    .await
                                    .context("refreshing registries for host-selected packages")?;
                                crate::install::load_registries(config)?
                            }
                        };
                        let closures = crate::install::acquire::acquire(
                            config,
                            &registries,
                            &missing,
                            printer,
                            &mut temporary_roots,
                        )
                        .await?;
                        let modules = super::realize_modules(
                            config,
                            &registries,
                            &closures,
                            printer,
                            false,
                            &mut temporary_roots,
                        )
                        .await?;
                        Ok::<_, anyhow::Error>((registries, closures, modules))
                    })
                })
                .join()
                .map_err(|_| anyhow::anyhow!("host package acquisition worker panicked"))?
        })?
    };
    Ok(ConfigurationPackages {
        names,
        registries,
        closures,
        modules,
        _temporary_roots: temporary_roots,
    })
}

pub(super) fn stage(
    generation: &Generation,
    profile: &Profile,
    installed: &[InstalledPackageRecord],
    packages: &ConfigurationPackages,
    prepared: &super::Prepared,
) -> Result<()> {
    let staged = Profile {
        path: generation.path.clone(),
        scope: profile.scope,
    };
    let selected = prepared.selected_paths();
    std::fs::create_dir_all(generation.path.join("usr"))?;
    for entry in installed {
        if selected.contains(entry.store_path.as_str()) {
            let hash = store_path_hash(&entry.store_path);
            std::os::unix::fs::symlink(&entry.store_path, generation.path.join("usr").join(hash))?;
            let mut metadata = entry.clone();
            if let Some(package) = &mut metadata.apm {
                package.explicit |= packages.names.contains(&package.name);
            }
            crate::profile::meta::write_meta(&staged, hash, &metadata)?;
        }
    }
    let now = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs(),
    )?;
    let entries = packages
        .closures
        .iter()
        .flat_map(|closure| {
            closure
                .closure
                .iter()
                .map(|entry| (closure.registry_name.as_str(), entry))
        })
        .chain(
            prepared
                .additional
                .iter()
                .map(|(registry, entry)| (registry.as_str(), entry)),
        );
    let mut written = BTreeSet::new();
    for (registry, entry) in entries {
        if !selected.contains(entry.store_path.as_str())
            || installed
                .iter()
                .any(|existing| existing.store_path == entry.store_path)
            || !written.insert(entry.store_path.clone())
        {
            continue;
        }
        let hash = store_path_hash(&entry.store_path);
        let root = generation.path.join("usr").join(hash);
        if !root.exists() {
            std::os::unix::fs::symlink(&entry.store_path, &root)?;
        }
        let metadata = InstalledPackageRecord {
            store_path: entry.store_path.clone(),
            pushed_at: now,
            pushed_by: "apm".into(),
            expires_at: None,
            is_root: true,
            last_accessed: now,
            access_count: 0,
            apm: Some(PackageInventoryDetails {
                name: entry.name.clone(),
                version: entry.version.clone(),
                explicit: packages.names.contains(&entry.name),
                registry: registry.into(),
                installed_at: aos_core::time::format_iso8601_utc_signed(now),
                held: false,
                source_drv: entry.source_drv.clone(),
                source_nar_hash: entry.source_nar_hash.clone(),
                deployment: entry.deployment.clone(),
                module_documentation: entry.module_documentation.clone(),
                qualification: entry.qualification.clone(),
                attestation: entry.attestation.clone(),
            }),
        };
        crate::profile::meta::write_meta(&staged, hash, &metadata)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use aos_registry_client::types::ProfileScope;
    use aos_registry_format::consumer::RegistryConfig;

    fn sample_registry(name: &str, url: &str, caches: Vec<CacheEntry>) -> RegistryConfig {
        RegistryConfig {
            name: name.into(),
            url: url.into(),
            priority: 100,
            enabled: true,
            commit: None,
            branch: None,
            channel: Some("stable".into()),
            tag: None,
            version: None,
            pin: None,
            max_staleness_seconds: None,
            caches,
            cache: Default::default(),
            upload_auth: None,
            signing_keys: Default::default(),
            signing: None,
        }
    }

    #[test]
    fn with_extra_caches_prepends_in_priority_order_ahead_of_registry_cdn() {
        let scratch = tempfile::tempdir().unwrap();
        let reg_dir = scratch.path().join("andyl");
        std::fs::create_dir_all(&reg_dir).unwrap();
        std::fs::write(
            reg_dir.join("registry.toml"),
            "[registry]\nname = \"andyl/main\"\n\n[caches]\nendpoint = \"https://cdn.aos.andyl.org/\"\npriority = 500\n",
        )
        .unwrap();

        let original = ApmConfig {
            settings: Default::default(),
            registries: vec![(
                sample_registry(
                    "andyl",
                    "https://cdn.aos.andyl.org/",
                    vec![CacheEntry {
                        url: "https://client-fallback.example/cache".into(),
                        priority: 900,
                    }],
                ),
                None,
            )],
            scope: ProfileScope::System,
        };

        let effective = with_extra_caches(
            &original,
            &[
                "http://10.0.0.1:8080/mirror/".into(),
                "https://regional.internal.example/aos".into(),
            ],
        );

        let chain =
            crate::download::resolve_mirror_chain(scratch.path(), &effective.registries[0].0);
        assert_eq!(
            chain,
            vec![
                "http://10.0.0.1:8080/mirror",
                "https://regional.internal.example/aos",
                "https://client-fallback.example/cache",
                "https://cdn.aos.andyl.org",
            ]
        );
        // Original config remains completely unmodified.
        assert_eq!(original.registries[0].0.caches.len(), 1);
    }
}
