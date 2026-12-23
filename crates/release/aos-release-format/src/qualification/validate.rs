//! Validation of qualification contracts and release-plan conformance.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Result, bail};

use crate::artifact::require_identifier;
use crate::plan::{
    QUALIFICATION_SNAPSHOT_RELEASE_PREFIX, QUALIFICATION_SNAPSHOT_TAG_PREFIX, ReleasePlan,
};
use crate::platform::{MatrixCell, Platform};

use super::types::{
    PackageExecution, QUALIFICATION_CONTRACT, QUALIFICATION_CONTRACT_ID, QualificationContract,
    TargetKind,
};
use super::{claims, environment, floors, profiles};

impl QualificationContract {
    /// Validates the catalog and minimum server-contract obligations.
    ///
    /// # Errors
    /// Returns an error for an unknown schema or identity, missing
    /// classifications, duplicate identities, absent mandatory gates, weakened
    /// assurance floors, or an invalid support policy, profile, destination,
    /// or fitness table.
    pub fn validate(&self) -> Result<()> {
        if self.schema_version != QUALIFICATION_CONTRACT || self.id != QUALIFICATION_CONTRACT_ID {
            bail!("unsupported qualification contract");
        }
        self.support
            .validate()
            .map_err(|error| anyhow::anyhow!("invalid support policy: {error}"))?;

        nonempty_strings(&self.promises, "contract promises")?;
        nonempty_strings(&self.exclusions, "contract exclusions")?;
        unique(
            self.targets.iter().map(|target| target.id.as_str()),
            "target",
        )?;
        unique(
            self.package_rules.iter().map(|rule| rule.name.as_str()),
            "package rule",
        )?;
        unique(
            self.requirements.iter().map(|gate| gate.id.as_str()),
            "requirement",
        )?;
        self.validate_package_rules()?;
        self.validate_deferred_platforms()?;
        self.validate_targets()?;
        self.validate_requirements()?;
        floors::validate_requirement_floors(self)?;
        claims::validate_claims(self)?;
        floors::validate_assurance_floors(self)?;
        profiles::validate_tables(self)
    }

    fn validate_requirements(&self) -> Result<()> {
        for gate in &self.requirements {
            nonempty_strings(&gate.checks, "acceptance conditions")?;
            claims::merge_measurements(&mut BTreeMap::new(), &gate.measurements)?;
            if gate.id == crate::release_tests::NATIVE_ADAPTER_MATRIX_REQUIREMENT {
                let spec = gate.native_operation_spec.as_ref().ok_or_else(|| {
                    anyhow::anyhow!(
                        "native adapter matrix requirement lacks its exact specification"
                    )
                })?;
                crate::release_tests::validate_native_operation_qualification_spec(spec)?;
                if gate
                    .checks
                    .iter()
                    .filter(|check| {
                        check.as_str() == crate::release_tests::NATIVE_ADAPTER_MATRIX_CHECK
                    })
                    .count()
                    != 1
                {
                    bail!("native adapter matrix requirement lacks its stable acceptance check");
                }
            } else if gate.native_operation_spec.is_some() {
                bail!("non-matrix qualification requirement carries a native adapter matrix");
            }
            for identity in ["subject", "policy", "executor", "environment"] {
                if !gate.invalidated_by.iter().any(|value| value == identity) {
                    bail!("requirement {} omits invalidation by {identity}", gate.id);
                }
            }
        }
        Ok(())
    }

    fn validate_package_rules(&self) -> Result<()> {
        if self.package_rules.is_empty()
            || self
                .package_rules
                .iter()
                .any(|rule| !rule.inherit_dependency_obligations)
        {
            bail!("qualification must classify packages and inherit dependency obligations");
        }
        for rule in &self.package_rules {
            let Some(execution) = &rule.execution else {
                continue;
            };
            require_identifier(
                execution.system_variant(),
                "package execution image variant",
            )?;
            if let PackageExecution::K3sFleet { topology, .. } = execution {
                if !topology.packages().contains(&rule.name.as_str()) {
                    bail!("K3s fleet topology does not exercise package {}", rule.name);
                }
                for package in topology.packages() {
                    if !self.package_rules.iter().any(|rule| rule.name == package) {
                        bail!("K3s fleet lacks its companion package rule {package}");
                    }
                }
            }
        }
        Ok(())
    }

    fn validate_targets(&self) -> Result<()> {
        for target in &self.targets {
            if !target.platform.supports_images() {
                bail!("reference image/container targets require Linux and explicit configuration");
            }
            target.environment.validate(target.platform)?;
            match (target.kind, target.environment.boot) {
                (TargetKind::Image, environment::BootImplementation::SystemdBootUki)
                | (TargetKind::Container, environment::BootImplementation::LinuxContainer) => {}
                _ => bail!("target boot implementation differs from its artifact kind"),
            }
        }
        for platform in Platform::LINUX {
            let deferred = self.is_deferred(platform);
            for kind in [TargetKind::Image, TargetKind::Container] {
                let required = self.targets.iter().any(|target| {
                    target.platform == platform && target.kind == kind && target.required
                });
                if deferred && required {
                    bail!("deferred platform {platform} cannot carry a required {kind:?} target");
                }
                if !deferred && !required {
                    bail!(
                        "server contract requires image and OCI targets on every Linux platform that is not deferred"
                    );
                }
            }
        }

        // A claim would turn a deferred target back into a release gate whose
        // evidence no case can ever produce.
        for claim in &self.claims {
            let deferred_target = self
                .targets
                .iter()
                .any(|target| target.id == claim.target && self.is_deferred(target.platform));
            if deferred_target {
                bail!("claim {} targets a deferred platform", claim.id);
            }
        }
        Ok(())
    }

    /// Requires a sorted, unique deferral list that keeps a Linux release.
    fn validate_deferred_platforms(&self) -> Result<()> {
        // Nix sorts the exported list by name, which differs from the
        // declaration order `Platform` derives `Ord` from.
        if self
            .deferred_platforms
            .windows(2)
            .any(|pair| pair[0].as_str() >= pair[1].as_str())
        {
            bail!("deferred platforms must be unique and sorted by name");
        }
        if self
            .deferred_platforms
            .iter()
            .any(|platform| !platform.supports_images())
        {
            bail!("only Linux platforms can be deferred");
        }
        if Platform::LINUX
            .into_iter()
            .all(|platform| self.is_deferred(platform))
        {
            bail!("a release contract must keep at least one Linux platform");
        }
        Ok(())
    }

    /// Requires the plan's gate and package populations to match this contract.
    ///
    /// Every image cell on a released platform must be an artifact. A deferred
    /// platform ships nothing, so its image and package cells must be blocked
    /// or inapplicable.
    ///
    /// # Errors
    /// Returns an error for policy drift, missing packages, omitted images,
    /// invalid destinations, an artifact on a deferred platform, or blocked
    /// cells or deferred platforms where a selected profile requires
    /// completeness.
    pub fn validate_plan(&self, plan: &ReleasePlan) -> Result<()> {
        self.validate()?;
        validate_plan_predecessor(plan)?;
        if plan.public_evidence_policy_digest != self.digest()? {
            bail!("release evidence policy differs from the frozen qualification contract");
        }
        crate::plan::destinations::validate_planned_destinations(plan, self)?;

        // The complete inventory also retains packages excluded from every
        // publication target. Blocked eligible targets still require rules.
        let packages: BTreeSet<_> = plan
            .packages
            .iter()
            .map(|package| package.name.as_str())
            .collect();
        let rules: BTreeSet<_> = self
            .package_rules
            .iter()
            .map(|rule| rule.name.as_str())
            .collect();
        if packages != rules {
            bail!("qualification classification differs from the complete package inventory");
        }
        if plan.images.is_empty() {
            bail!("server qualification requires the Linux image matrix");
        }
        self.validate_plan_images(plan)?;
        self.validate_deferred_packages(plan)?;
        self.validate_package_execution_images(plan)?;
        let complete = self.requires_complete_matrix(plan)?;
        if complete && !self.deferred_platforms.is_empty() {
            bail!(
                "qualification profile requires a complete matrix, but the contract defers a platform"
            );
        }
        if complete
            && plan.packages.iter().any(|package| {
                package
                    .platforms
                    .iter()
                    .any(|cell| cell.decision.is_blocked())
            })
        {
            bail!("qualification profile requires a complete package matrix");
        }
        Ok(())
    }

    fn validate_plan_images(&self, plan: &ReleasePlan) -> Result<()> {
        for image in &plan.images {
            for cell in &image.platforms {
                let artifact = matches!(cell.decision, MatrixCell::Artifact { .. });
                if self.is_deferred(cell.platform) {
                    if artifact {
                        bail!(
                            "deferred platform {} cannot ship system image {}",
                            cell.platform,
                            image.system_variant
                        );
                    }
                } else if !artifact {
                    bail!("required server image target is blocked or inapplicable");
                }
            }
        }
        Ok(())
    }

    /// Rejects package artifacts on deferred platforms.
    ///
    /// The inventory blocks these cells; an artifact here means the plan was
    /// derived from a different deferral list than the contract it binds.
    fn validate_deferred_packages(&self, plan: &ReleasePlan) -> Result<()> {
        for package in &plan.packages {
            for cell in &package.platforms {
                if self.is_deferred(cell.platform)
                    && matches!(cell.decision, MatrixCell::Artifact { .. })
                {
                    bail!(
                        "deferred platform {} cannot ship package {}",
                        cell.platform,
                        package.name
                    );
                }
            }
        }
        Ok(())
    }

    /// Rejects missing package execution images before builds or signatures.
    pub(super) fn validate_package_execution_images(&self, plan: &ReleasePlan) -> Result<()> {
        for package in &plan.packages {
            let Some(execution) = self
                .package_rules
                .iter()
                .find(|rule| rule.name == package.name)
                .and_then(|rule| rule.execution.as_ref())
            else {
                continue;
            };

            for cell in package
                .platforms
                .iter()
                .filter(|cell| matches!(cell.decision, MatrixCell::Artifact { .. }))
            {
                let variant = execution.system_variant();
                let bound_image = plan
                    .images
                    .iter()
                    .find(|image| image.system_variant == variant);
                let image_cell = bound_image.and_then(|image| {
                    image
                        .platforms
                        .iter()
                        .find(|image_cell| image_cell.platform == cell.platform)
                });
                if !image_cell.is_some_and(|image_cell| {
                    matches!(image_cell.decision, MatrixCell::Artifact { .. })
                }) {
                    bail!(
                        "package {} requires execution image {variant} for {} in the release plan",
                        package.name,
                        cell.platform,
                    );
                }
            }
        }
        Ok(())
    }
}

fn validate_plan_predecessor(plan: &ReleasePlan) -> Result<()> {
    let snapshot_release_id = format!("{QUALIFICATION_SNAPSHOT_RELEASE_PREFIX}{}", plan.version);
    let snapshot_source_tag = format!("{QUALIFICATION_SNAPSHOT_TAG_PREFIX}{}", plan.version);
    match &plan.qualification_predecessor {
        Some(prior)
            if prior.registry == plan.registry
                && prior.release_id != plan.release_id
                && !plan
                    .release_id
                    .starts_with(QUALIFICATION_SNAPSHOT_RELEASE_PREFIX)
                && !plan
                    .source
                    .source_tag
                    .starts_with(QUALIFICATION_SNAPSHOT_TAG_PREFIX) =>
        {
            require_identifier(&prior.release_id, "qualification predecessor release")
        }
        None if plan.release_id == snapshot_release_id
            && plan.source.source_tag == snapshot_source_tag
            && plan.destinations.is_empty() =>
        {
            Ok(())
        }
        None if plan.first_release
            && plan.registry_base_generation == 0
            && !plan
                .release_id
                .starts_with(QUALIFICATION_SNAPSHOT_RELEASE_PREFIX)
            && !plan
                .source
                .source_tag
                .starts_with(QUALIFICATION_SNAPSHOT_TAG_PREFIX) =>
        {
            Ok(())
        }
        _ => bail!(
            "server contract requires a distinct same-registry predecessor, a first-release bootstrap plan (generation 0), or an explicitly reserved non-public qualification snapshot"
        ),
    }
}

fn nonempty_strings(values: &[String], label: &str) -> Result<()> {
    if values.is_empty() || values.iter().any(|value| value.trim().is_empty()) {
        bail!("{label} must be nonempty");
    }
    if values.iter().collect::<BTreeSet<_>>().len() != values.len() {
        bail!("duplicate {label}");
    }
    Ok(())
}

fn unique<'a>(values: impl Iterator<Item = &'a str>, label: &str) -> Result<()> {
    let mut seen = BTreeSet::new();
    for value in values {
        require_identifier(value, label)?;
        if !seen.insert(value) {
            bail!("duplicate {label}: {value}");
        }
    }
    Ok(())
}
