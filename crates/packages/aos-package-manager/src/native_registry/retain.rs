//! Retained module reloading, installed package envelopes, and metadata recovery.

use std::path::PathBuf;

use anyhow::{Context, Result, ensure};
use aos_deployment::retention::ArtifactAdmission;
use aos_deployment::store::verification::query_store_paths_in;
use aos_deployment_format::inventory::InstalledPackageRecord;
use aos_deployment_format::model::{Envelope, ModuleSource};
use aos_registry_client::registry::store_path_hash;
use aos_registry_format::consumer::PackageMeta;

use super::resolver::{NativeRegistry, envelope_key, same_package_context};
use super::{roots, solver};

impl NativeRegistry<'_> {
    pub(crate) fn retain_modules(
        &mut self,
        descriptor: &aos_deployment_format::input::EvaluationInput,
        desired: &aos_deployment_format::model::Deployment,
    ) -> Result<()> {
        self.resolution_lock = descriptor.resolution_lock.clone();
        self.retained_module_sources = descriptor
            .packages
            .modules
            .iter()
            .map(|module| {
                Ok(ModuleSource {
                    name: module.name.clone(),
                    version: module.version.clone(),
                    source: module.config_root.clone(),
                    entrypoint: module
                        .module
                        .strip_prefix(&format!("{}/", module.config_root))
                        .context("retained module entrypoint is outside its source root")?
                        .to_owned(),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        {
            let requesters = descriptor
                .resolution_lock
                .iter()
                .flat_map(|lock| lock.requesters.iter());
            for (artifact, path) in descriptor.package_envelopes.iter().chain(requesters) {
                let root = path.to_str().context("requester envelope is not UTF-8")?;
                ensure!(
                    desired.inputs().iter().any(|input| input == root),
                    "lock requester envelope is not retained"
                );
                self.admission.admit(root)?;
                let bytes = aos_deployment::document::read_regular_store_document_in(
                    &path.join("deployment.json"),
                    &self.admission.executable,
                    &Default::default(),
                )?;
                let envelope = Envelope::decode(&bytes)?;
                ensure!(
                    envelope.package.canonical_catalog().path == *artifact,
                    "lock requester identity changed"
                );
                solver::check_os_requirement(&envelope, descriptor.os_release.as_ref())?;
                self.module_envelopes
                    .insert(envelope_key(&envelope), path.clone());
                self.retained_inputs.insert(path.clone());
                self.cache_envelope(envelope)?;
            }
        }
        for module in &descriptor.packages.modules {
            let path = descriptor
                .module_envelopes
                .get(&module.name)
                .context("retained module lacks its original deployment envelope")?;
            let root = path.to_str().context("module envelope root is not UTF-8")?;
            ensure!(
                desired.inputs().iter().any(|input| input == root),
                "committed deployment does not retain its module envelope"
            );
            self.admission.admit(root)?;
            let bytes = aos_deployment::document::read_regular_store_document_in(
                &path.join("deployment.json"),
                &self.admission.executable,
                &aos_activation::adapter::CancellationToken::default(),
            )?;
            let envelope = Envelope::decode(&bytes)?;
            ensure!(
                envelope.system == descriptor.packages.system
                    && envelope.module_record().as_ref() == Some(module),
                "retained module envelope differs from its admitted module catalog"
            );
            for dependency in &envelope.module_dependencies {
                if dependency.is_ranged() {
                    continue;
                }
                let dependency = dependency.seed();
                ensure!(
                    descriptor
                        .packages
                        .modules
                        .iter()
                        .any(|record| record.name == dependency.name
                            && record.version == dependency.version
                            && record.config_root == dependency.source
                            && record.module
                                == format!("{}/{}", dependency.source, dependency.entrypoint)),
                    "retained module envelope has an unresolved dependency"
                );
            }
            let key = envelope_key(&envelope);
            self.cache_envelope(envelope)?;
            self.module_envelopes.insert(key, path.clone());
            self.retained_inputs.insert(path.clone());
        }
        if let Some(lock) = &self.resolution_lock {
            let envelopes = self
                .envelopes
                .values()
                .filter(|envelope| {
                    descriptor
                        .packages
                        .modules
                        .iter()
                        .any(|module| envelope.module_record().as_ref() == Some(module))
                        || lock
                            .requesters
                            .contains_key(&envelope.package.canonical_catalog().path)
                })
                .cloned()
                .collect::<Vec<_>>();
            lock.validate(&envelopes)?;
        }
        let retained = self
            .envelopes
            .values()
            .filter(|envelope| {
                descriptor
                    .packages
                    .modules
                    .iter()
                    .any(|module| envelope.module_record().as_ref() == Some(module))
                    || descriptor.resolution_lock.as_ref().is_some_and(|lock| {
                        lock.requesters
                            .contains_key(&envelope.package.canonical_catalog().path)
                    })
            })
            .cloned()
            .collect::<Vec<_>>();
        self.retained_envelopes = retained;
        Ok(())
    }

    pub(crate) fn retained_roots(&self, original_packages: &[Envelope]) -> Result<Vec<Envelope>> {
        let mut retained = self.retained_envelopes.clone();
        for envelope in original_packages {
            if !retained.contains(envelope) {
                retained.push(envelope.clone());
            }
        }
        let root_names = roots::root_names(&retained)?;
        Ok(retained
            .into_iter()
            .filter(|envelope| root_names.contains(&envelope.package.name))
            .collect())
    }

    pub(crate) fn metadata(&self, path: &str) -> Result<(String, PackageMeta)> {
        if let Some(selected) = self.registries.registries().iter().find_map(|registry| {
            registry
                .get_by_hash(store_path_hash(path))
                .filter(|meta| meta.store_path == path)
                .map(|meta| (registry.config.name.clone(), meta.clone()))
        }) {
            return Ok(selected);
        }
        let mut matches = self.envelopes.values().filter(|envelope| {
            envelope
                .package
                .outputs
                .values()
                .any(|output| output == path)
        });
        let envelope = matches
            .next()
            .context("native payload has no authenticated package envelope")?;
        ensure!(
            matches.all(|other| same_package_context(envelope, other)),
            "native payload has ambiguous authenticated package contexts"
        );
        let (registry, canonical) = self
            .registries
            .all_versions(&envelope.package.name)
            .into_iter()
            .find(|(_, meta)| {
                meta.version == envelope.package.version
                    && meta.store_path == envelope.package.canonical_catalog().path
            })
            .context("named native output lacks canonical signed package metadata")?;
        let output = canonical
            .named_outputs
            .values()
            .find(|output| output.store_path == path)
            .context("named native output lacks its own signed output metadata")?;
        let deployment = output
            .deployment
            .as_ref()
            .context("named native output lacks its own deployment envelope")?;
        let evidence = self
            .admission
            .identities
            .get(path)
            .context("named native output lacks an admitted signed NAR identity")?;
        ensure!(
            evidence.release.as_ref() == registry.release_trust(),
            "named native output admission differs from its package release"
        );
        let mut selected = canonical.clone();
        selected.store_path = path.into();
        selected.deployment = Some(deployment.clone());
        selected.attestation = output.attestation.clone();
        selected.nar_hash = evidence.nar_hash.to_string();
        selected.nar_size = evidence.nar_size;
        selected.references.clone_from(&evidence.references);
        // The canonical output's closure size does not describe this selected
        // root. Resolve the exact admitted closure rather than copying it.
        selected.closure_size = query_store_paths_in(
            &["--query", "--requisites"],
            path,
            Some(&self.admission.executable),
        )?
        .iter()
        .try_fold(0_u64, |total, root| {
            let size = self
                .admission
                .identities
                .get(root)
                .context("named native output closure lacks signed NAR evidence")?
                .nar_size;
            total
                .checked_add(size)
                .context("named native output closure size overflow")
        })?;
        Ok((registry.config.name.clone(), selected))
    }

    pub(crate) fn installed(&mut self, installed: &InstalledPackageRecord) -> Result<Envelope> {
        let meta = installed
            .apm
            .as_ref()
            .context("installed package lacks native package identity")?;
        let artifact = meta
            .deployment
            .as_ref()
            .context("installed package lacks retained native deployment metadata")?;
        self.retained_inputs
            .insert(PathBuf::from(&artifact.store_path));
        for documentation in [&meta.module_documentation].into_iter().flatten() {
            self.retained_inputs
                .insert(PathBuf::from(&documentation.store_path));
        }
        self.admission.admit(&artifact.store_path)?;
        let envelope = aos_deployment::artifact::read_envelope_in(
            artifact,
            &meta.name,
            &meta.version,
            &aos_registry_format::platform::native_platform(),
            &self.admission.executable,
            &aos_activation::adapter::CancellationToken::default(),
        )?;
        ensure!(
            envelope
                .package
                .outputs
                .values()
                .any(|path| path == &installed.store_path),
            "retained native envelope differs from installed payload"
        );
        self.cache_envelope(envelope.clone())?;
        self.module_envelopes
            .insert(envelope_key(&envelope), PathBuf::from(&artifact.store_path));
        Ok(envelope)
    }
}
