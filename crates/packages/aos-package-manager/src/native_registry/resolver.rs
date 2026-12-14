//! Authenticated envelope resolution and scope solving for native profiles.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use anyhow::{Context, Result, ensure};
use aos_deployment::evaluation::PackageResolver;
use aos_deployment::store::verification::verify_store_object_in;
use aos_deployment_format::model::{Envelope, ModuleDependency, ModuleSource};
use aos_registry_client::registry::RegistrySet;
use aos_registry_format::consumer::PackageMeta;

use super::admission::{VerifiedRegistryRoots, catalog_nar_hash};
use super::solver;

/// Parameters controlling native package scope resolution.
pub(crate) struct ScopeResolutionRequest<'a> {
    pub(crate) system: &'a str,
    pub(crate) roots: Vec<Envelope>,
    pub(crate) payloads: &'a [aos_deployment_format::model::Artifact],
    pub(crate) allow_resolution: bool,
    pub(crate) refresh_names: Option<&'a BTreeSet<String>>,
    pub(crate) cancellation: &'a aos_activation::adapter::CancellationToken,
    pub(crate) os_release: Option<&'a aos_module_docs::runtime::OsRelease>,
}

/// Resolves exact native envelopes from the authenticated registry selection.
pub(crate) struct NativeRegistry<'a> {
    pub(super) registries: &'a RegistrySet,
    pub(super) admission: VerifiedRegistryRoots,
    pub(super) envelopes: BTreeMap<(String, String, String), Envelope>,
    pub(super) retained_inputs: BTreeSet<PathBuf>,
    pub(super) module_envelopes: BTreeMap<(String, String, String), PathBuf>,
    pub(super) resolution_lock: Option<aos_deployment_format::resolution_lock::ResolutionLock>,
    pub(super) retained_module_sources: Vec<ModuleSource>,
    pub(super) retained_envelopes: Vec<Envelope>,
    candidate_priorities: BTreeMap<(String, String, String), usize>,
    companion_inputs: BTreeMap<(String, String, String), BTreeSet<PathBuf>>,
}

impl<'a> NativeRegistry<'a> {
    pub(crate) fn new(registries: &'a RegistrySet, admission: VerifiedRegistryRoots) -> Self {
        Self {
            registries,
            admission,
            envelopes: BTreeMap::new(),
            retained_inputs: BTreeSet::new(),
            module_envelopes: BTreeMap::new(),
            resolution_lock: None,
            retained_module_sources: Vec::new(),
            retained_envelopes: Vec::new(),
            candidate_priorities: BTreeMap::new(),
            companion_inputs: BTreeMap::new(),
        }
    }

    pub(crate) fn package(&mut self, registry_name: &str, meta: &PackageMeta) -> Result<Envelope> {
        let registry = self
            .registries
            .get_registry(registry_name)
            .context("native package registry is unavailable")?;
        let deployment = meta
            .deployment
            .as_ref()
            .context("selected package lacks a native deployment envelope")?;
        self.retained_inputs
            .insert(PathBuf::from(&deployment.store_path));
        for documentation in [&meta.module_documentation].into_iter().flatten() {
            self.retained_inputs
                .insert(PathBuf::from(&documentation.store_path));
        }
        ensure!(
            registry.release_trust().is_some(),
            "native package lacks signed-release authentication"
        );
        verify_store_object_in(
            &deployment.store_path,
            catalog_nar_hash(&deployment.nar_hash, "deployment envelope")?,
            deployment.nar_size,
            &deployment.references,
            Some(&self.admission.executable),
        )?;
        self.admission
            .capture_closure(registry, &deployment.store_path)?;
        for documentation in [&meta.module_documentation].into_iter().flatten() {
            verify_store_object_in(
                &documentation.store_path,
                catalog_nar_hash(&documentation.nar_hash, "module documentation")?,
                documentation.nar_size,
                &documentation.references,
                Some(&self.admission.executable),
            )?;
            self.admission
                .capture_closure(registry, &documentation.store_path)?;
        }
        let envelope = aos_deployment::artifact::read_envelope_in(
            deployment,
            &meta.name,
            &meta.version,
            &meta.platform,
            &self.admission.executable,
            &aos_activation::adapter::CancellationToken::default(),
        )?;
        envelope.verify_catalog_resolution(
            meta.version_requirement.as_deref(),
            meta.os_version.as_deref(),
            &meta.module_dependencies,
        )?;
        let priority = self
            .registries
            .registries()
            .iter()
            .position(|registry| registry.config.name == registry_name)
            .context("candidate registry priority is absent")?;
        self.candidate_priorities
            .entry(envelope_key(&envelope))
            .and_modify(|previous| *previous = (*previous).min(priority))
            .or_insert(priority);
        self.companion_inputs.insert(
            envelope_key(&envelope),
            std::iter::once(PathBuf::from(&deployment.store_path))
                .chain(
                    meta.module_documentation
                        .iter()
                        .map(|metadata| PathBuf::from(&metadata.store_path)),
                )
                .collect(),
        );
        ensure!(
            envelope
                .package
                .outputs
                .values()
                .any(|path| path == &meta.store_path),
            "native envelope changed its signed payload output"
        );
        self.admission
            .capture_available(registry, envelope.package.outputs.values().cloned())?;
        self.cache_envelope(envelope.clone())?;
        self.module_envelopes.insert(
            envelope_key(&envelope),
            PathBuf::from(&deployment.store_path),
        );
        Ok(envelope)
    }

    // Runtime roles may refer to different builds with identical name/version.
    // Only exact artifact catalogs share a cache entry; module lookup separately
    // requires one unambiguous package context for the pinned module source.
    pub(super) fn cache_envelope(&mut self, envelope: Envelope) -> Result<()> {
        let key = envelope_key(&envelope);
        if let Some(previous) = self.envelopes.get(&key) {
            ensure!(
                same_package_context(previous, &envelope),
                "native artifact coordinate has conflicting package envelopes"
            );
        }
        self.envelopes.insert(key, envelope);
        Ok(())
    }

    fn cached_module(&self, source: &ModuleSource) -> Result<Option<Envelope>> {
        let mut matches = self
            .envelopes
            .values()
            .filter(|envelope| envelope.module.as_ref() == Some(source));
        let Some(envelope) = matches.next() else {
            return Ok(None);
        };
        ensure!(
            matches.all(|other| same_package_context(envelope, other)),
            "pinned native module source has ambiguous artifact contexts"
        );
        Ok(Some(envelope.clone()))
    }

    /// Checks whether an output has retained original admission evidence.
    ///
    /// # Errors
    /// Returns an error if a retained image or signed release receipt is invalid.
    pub(crate) fn has_output_authority(
        &self,
        artifact: &aos_deployment_format::model::Artifact,
    ) -> Result<bool> {
        self.admission.has_output_authority(&artifact.path)
    }

    pub(crate) fn into_admission(self) -> VerifiedRegistryRoots {
        self.admission
    }

    pub(crate) fn resolve_scope(
        &mut self,
        request: ScopeResolutionRequest<'_>,
    ) -> Result<(
        aos_deployment_format::model::ResolvedPackages,
        Option<aos_deployment_format::resolution_lock::ResolutionLock>,
    )> {
        let ScopeResolutionRequest {
            system,
            roots,
            payloads,
            allow_resolution,
            refresh_names,
            cancellation,
            os_release,
        } = request;
        if allow_resolution {
            let mut candidates = self.envelopes.values().cloned().collect::<Vec<_>>();
            candidates.retain(|candidate| candidate.system == system);
            candidates.sort_by(|left, right| {
                let priority = self
                    .candidate_priorities
                    .get(&envelope_key(left))
                    .copied()
                    .unwrap_or(usize::MAX)
                    .cmp(
                        &self
                            .candidate_priorities
                            .get(&envelope_key(right))
                            .copied()
                            .unwrap_or(usize::MAX),
                    );
                priority
                    .then_with(|| {
                        aos_registry_client::registry::parse::compare_registry_versions(
                            &right.package.version,
                            &left.package.version,
                        )
                    })
                    .then_with(|| envelope_key(left).cmp(&envelope_key(right)))
            });
            let mut solution = solver::solve(
                &roots,
                &candidates,
                self.resolution_lock.as_ref(),
                &self.retained_module_sources,
                refresh_names,
                cancellation,
                os_release,
            )?;
            if let Some(lock) = &mut solution.lock {
                for edge in &lock.edges {
                    let envelope = solution
                        .envelopes
                        .iter()
                        .find(|envelope| envelope.package.canonical_catalog() == edge.requester)
                        .context("solved requester envelope is absent")?;
                    let path = self
                        .module_envelopes
                        .get(&envelope_key(envelope))
                        .context("solved requester lacks authenticated companion")?;
                    lock.requesters
                        .insert(edge.requester.path.clone(), path.clone());
                }
                lock.validate(&solution.envelopes)?;
            }
            self.resolution_lock = solution.lock;
        }
        let packages = aos_deployment::evaluation::resolve_packages(system, roots.clone(), self)?;
        let mut selected = BTreeMap::new();
        for mut root in roots {
            root.package = root.package.canonical_catalog();
            selected.insert(root.package.name.clone(), root);
        }
        for module in &packages.modules {
            let envelope = self
                .envelopes
                .values()
                .find(|envelope| envelope.module_record().as_ref() == Some(module))
                .context("selected module envelope is absent")?;
            selected
                .entry(envelope.package.name.clone())
                .or_insert_with(|| envelope.clone());
        }
        let selected = selected.into_values().collect::<Vec<_>>();
        for envelope in &selected {
            solver::check_os_requirement(envelope, os_release)?;
        }
        let mut lock = self.resolution_lock.clone();
        if let Some(value) = &mut lock {
            value.edges.retain(|edge| {
                selected
                    .iter()
                    .any(|envelope| envelope.package.canonical_catalog() == edge.requester)
            });
            value
                .requesters
                .retain(|path, _| value.edges.iter().any(|edge| &edge.requester.path == path));
            value.validate(&selected)?;
            if !value.edges.iter().any(|edge| edge.requirement.is_ranged()) {
                lock = None;
            }
        }
        let selected_keys: BTreeSet<_> = selected
            .iter()
            .map(envelope_key)
            .chain(
                self.envelopes
                    .values()
                    .filter(|envelope| {
                        payloads.iter().any(|payload| {
                            envelope.package.canonical_catalog() == payload.canonical_catalog()
                        })
                    })
                    .map(envelope_key),
            )
            .collect();
        let excluded: BTreeSet<_> = self
            .companion_inputs
            .iter()
            .filter(|(key, _)| !selected_keys.contains(*key))
            .flat_map(|(_, inputs)| inputs.iter().cloned())
            .collect();
        let retained: BTreeSet<_> = self
            .companion_inputs
            .iter()
            .filter(|(key, _)| selected_keys.contains(*key))
            .flat_map(|(_, inputs)| inputs.iter().cloned())
            .collect();
        self.retained_inputs
            .retain(|input| !excluded.contains(input) || retained.contains(input));
        Ok((packages, lock))
    }

    pub(crate) fn retained_inputs(&self) -> Vec<PathBuf> {
        self.retained_inputs
            .iter()
            .cloned()
            .chain(self.admission.image.receipt_roots())
            .collect()
    }

    pub(crate) fn package_envelopes(
        &self,
        packages: &aos_deployment_format::model::ResolvedPackages,
    ) -> Result<BTreeMap<String, PathBuf>> {
        packages
            .artifacts
            .iter()
            .map(|artifact| {
                let envelope = self
                    .envelopes
                    .values()
                    .find(|envelope| {
                        envelope.package.canonical_catalog() == artifact.canonical_catalog()
                    })
                    .context("selected payload lacks its authenticated envelope")?;
                let root = self
                    .module_envelopes
                    .get(&envelope_key(envelope))
                    .context("selected payload lacks its retained envelope")?;
                Ok((artifact.canonical_catalog().path, root.clone()))
            })
            .collect()
    }

    pub(crate) fn module_envelopes(
        &self,
        packages: &aos_deployment_format::model::ResolvedPackages,
    ) -> Result<BTreeMap<String, PathBuf>> {
        packages
            .modules
            .iter()
            .map(|module| {
                let envelope = self
                    .envelopes
                    .values()
                    .find(|envelope| envelope.module_record().as_ref() == Some(module))
                    .context("resolved module lacks its exact authenticated package context")?;
                let path = self
                    .module_envelopes
                    .get(&envelope_key(envelope))
                    .context("resolved module lacks its original deployment envelope")?;
                Ok((module.name.clone(), path.clone()))
            })
            .collect()
    }
}

// Selected payload outputs do not change the package-owned module context.
// Every other authenticated envelope field must remain identical.
pub(crate) fn same_package_context(left: &Envelope, right: &Envelope) -> bool {
    let mut package = left.package.clone();
    package.path.clone_from(&right.package.path);
    package == right.package
        && left.schema == right.schema
        && left.system == right.system
        && left.module == right.module
        && left.runtime_dependencies == right.runtime_dependencies
        && left.module_dependencies == right.module_dependencies
        && left.version_requirement == right.version_requirement
        && left.os_version == right.os_version
}

pub(super) fn envelope_key(envelope: &Envelope) -> (String, String, String) {
    (
        envelope.package.name.clone(),
        envelope.package.version.clone(),
        envelope.package.canonical_catalog().path,
    )
}

impl PackageResolver for NativeRegistry<'_> {
    fn resolve(&mut self, dependency: &ModuleDependency) -> Result<Envelope> {
        let source = if dependency.is_ranged() {
            let lock = self
                .resolution_lock
                .as_ref()
                .context("ranged module dependency requires an exact retained resolution lock")?;
            let matches = lock
                .edges
                .iter()
                .filter(|edge| &edge.requirement == dependency)
                .collect::<Vec<_>>();
            let edge = matches
                .first()
                .context("ranged dependency is absent from retained lock")?;
            ensure!(
                matches.iter().all(|other| other.selected == edge.selected),
                "lock has conflicting dependency choices"
            );
            edge.selected.clone()
        } else {
            dependency.seed().clone()
        };
        let source = &source;
        if let Some(envelope) = self.cached_module(source)? {
            return Ok(envelope);
        }
        ensure!(
            !dependency.is_ranged(),
            "locked module companion is unavailable; replay does not discover new releases"
        );
        let candidates = self
            .registries
            .all_versions(&source.name)
            .into_iter()
            .filter(|(_, meta)| meta.version == source.version && meta.deployment.is_some())
            .map(|(registry, meta)| (registry.config.name.clone(), meta.clone()))
            .collect::<Vec<_>>();
        for (registry, meta) in candidates {
            self.package(&registry, &meta)?;
        }
        if let Some(envelope) = self.cached_module(source)? {
            return Ok(envelope);
        }
        anyhow::bail!(
            "exact native module dependency {}@{} is unavailable",
            source.name,
            source.version
        )
    }
}
