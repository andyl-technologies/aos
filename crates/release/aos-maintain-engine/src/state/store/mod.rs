//! Repository-bound inventory, discovery, assessment, plan, run, gate, repair, and PR persistence.
//!
//! Stores content-addressed immutable snapshots alongside atomic latest-pointer
//! projections so active runs stay isolated from subsequent scans and gate
//! retries can be verified against exact SHA-256 digests.

mod gates;
mod materialization;
mod runs;

use anyhow::{Result, bail};
use aos_core::Sha256Digest;
use aos_package_maintenance::discovery::DiscoverySnapshotV1;
use aos_package_maintenance::envelope::InventoryEnvelopeV1;
use aos_package_maintenance::plan::PackageUpdatePlanV1;

use super::StateStore;
use super::io::{
    atomic_write, read_optional, secure_directory, validate_state_name, write_immutable,
};

impl StateStore {
    /// Writes the latest repository-bound inventory projection atomically and
    /// retains an immutable content-addressed copy by envelope digest.
    pub(crate) fn write_inventory(&self, inventory: &InventoryEnvelopeV1) -> Result<()> {
        inventory.validate()?;
        let digest = Sha256Digest::of_canonical(
            aos_package_maintenance::MAINTENANCE_INVENTORY_ENVELOPE_V1,
            inventory,
        )?;
        let inventories = self.repository.join("inventories");
        secure_directory(&inventories)?;
        write_immutable(&inventories, &format!("{}.json", digest.hex()), inventory)?;
        atomic_write(&self.repository, "inventory.json", inventory)
    }

    /// Reads an immutable inventory envelope matching `plan`, preferring the
    /// per-run copy, then the content-addressed store, and finally the latest
    /// repository projection.
    pub(crate) fn read_plan_inventory(
        &self,
        run_id: Option<&str>,
        plan: &PackageUpdatePlanV1,
    ) -> Result<Option<InventoryEnvelopeV1>> {
        if let Some(run_id) = run_id
            && let Some(envelope) = self.read_run_inventory_raw(run_id)?
        {
            let digest = Sha256Digest::of_canonical(
                aos_package_maintenance::MAINTENANCE_INVENTORY_ENVELOPE_V1,
                &envelope,
            )?;
            if digest != plan.inventory_envelope_digest {
                bail!("per-run inventory snapshot disagrees with the immutable plan");
            }
            return Ok(Some(envelope));
        }

        let by_digest_path = self
            .repository
            .join("inventories")
            .join(format!("{}.json", plan.inventory_envelope_digest.hex()));
        if let Some(envelope) =
            read_optional::<InventoryEnvelopeV1>(&by_digest_path, "plan inventory snapshot")?
        {
            envelope.validate()?;
            let digest = Sha256Digest::of_canonical(
                aos_package_maintenance::MAINTENANCE_INVENTORY_ENVELOPE_V1,
                &envelope,
            )?;
            if digest != plan.inventory_envelope_digest {
                bail!("content-addressed inventory snapshot disagrees with its digest");
            }
            return Ok(Some(envelope));
        }

        if let Some(envelope) = self.read_inventory()? {
            let digest = Sha256Digest::of_canonical(
                aos_package_maintenance::MAINTENANCE_INVENTORY_ENVELOPE_V1,
                &envelope,
            )?;
            if digest == plan.inventory_envelope_digest {
                return Ok(Some(envelope));
            }
        }

        Ok(None)
    }

    fn read_run_inventory_raw(&self, run_id: &str) -> Result<Option<InventoryEnvelopeV1>> {
        let path = self.run_directory(run_id)?.join("inventory.json");
        let Some(envelope): Option<InventoryEnvelopeV1> =
            read_optional(&path, "run inventory snapshot")?
        else {
            return Ok(None);
        };
        envelope.validate()?;
        Ok(Some(envelope))
    }

    /// Reads and validates the latest repository-bound inventory projection.
    pub(crate) fn read_inventory(&self) -> Result<Option<InventoryEnvelopeV1>> {
        let Some(value) = read_optional(&self.repository.join("inventory.json"), "inventory")?
        else {
            return Ok(None);
        };
        let inventory: InventoryEnvelopeV1 = value;
        inventory.validate()?;
        Ok(Some(inventory))
    }

    /// Writes an immutable content-addressed discovery snapshot and latest pointer.
    pub(crate) fn write_discovery(&self, snapshot: &DiscoverySnapshotV1) -> Result<Sha256Digest> {
        snapshot.validate()?;
        let digest =
            Sha256Digest::of_canonical(aos_package_maintenance::DISCOVERY_SNAPSHOT_V1, snapshot)?;
        let snapshots = self.repository.join("discovery");
        secure_directory(&snapshots)?;
        let name = format!("{}.json", digest.hex());
        write_immutable(&snapshots, &name, snapshot)?;
        atomic_write(&self.repository, "discovery-latest.json", snapshot)?;
        Ok(digest)
    }

    /// Reads and validates the latest discovery projection, when present.
    pub(crate) fn read_discovery(&self) -> Result<Option<DiscoverySnapshotV1>> {
        let Some(value) = read_optional(
            &self.repository.join("discovery-latest.json"),
            "discovery snapshot",
        )?
        else {
            return Ok(None);
        };
        let snapshot: DiscoverySnapshotV1 = value;
        snapshot.validate()?;
        Ok(Some(snapshot))
    }

    /// Writes a content-addressed assessment result and updates the latest pointer.
    pub(crate) fn write_assessment(
        &self,
        assessment: &aos_assessment::evaluator::PackageAssessmentV1,
    ) -> Result<()> {
        let dir = self.repository.join("assessments");
        secure_directory(&dir)?;
        let name = format!("{}.json", assessment.assessment_digest.hex());
        write_immutable(&dir, &name, assessment)?;
        atomic_write(&self.repository, "assessment-latest.json", assessment)?;
        Ok(())
    }

    /// Reads the latest locally retained assessment result, when present.
    pub(crate) fn read_latest_assessment(
        &self,
    ) -> Result<Option<aos_assessment::evaluator::PackageAssessmentV1>> {
        read_optional(
            &self.repository.join("assessment-latest.json"),
            "package assessment",
        )
    }

    /// Stores one immutable plan beneath its deterministic plan identity.
    pub(crate) fn write_plan(&self, plan: &PackageUpdatePlanV1) -> Result<Sha256Digest> {
        plan.validate()?;
        let plans = self.repository.join("plans");
        secure_directory(&plans)?;
        let name = format!("{}.json", plan.plan_id);
        write_immutable(&plans, &name, plan)?;
        Sha256Digest::of_canonical(aos_package_maintenance::PACKAGE_UPDATE_PLAN_V1, plan)
    }

    /// Reads an exact immutable plan identity.
    pub(crate) fn read_plan(&self, plan_id: &str) -> Result<Option<PackageUpdatePlanV1>> {
        validate_state_name(plan_id, "plan")?;
        let Some(plan) = read_optional(
            &self
                .repository
                .join("plans")
                .join(format!("{plan_id}.json")),
            "package update plan",
        )?
        else {
            return Ok(None);
        };
        let plan: PackageUpdatePlanV1 = plan;
        plan.validate()?;
        Ok(Some(plan))
    }
}
