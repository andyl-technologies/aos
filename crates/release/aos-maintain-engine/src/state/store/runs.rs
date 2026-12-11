//! Durable run reservation, projection persistence, and pull-request publication/observation state.

use std::collections::BTreeSet;
use std::fs;

use anyhow::{Context as _, Result, bail};
use aos_core::Sha256Digest;
use aos_package_maintenance::PACKAGE_UPDATE_PR_PUBLICATION_V2;
use aos_package_maintenance::envelope::InventoryEnvelopeV1;
use aos_package_maintenance::plan::PackageUpdatePlanV1;
use aos_package_maintenance::remote::{PullRequestObservationV1, PullRequestPublicationV2};
use aos_package_maintenance::run::PackageUpdateRunV1;

use super::super::StateStore;
use super::super::io::{
    atomic_write, read_optional, secure_directory, validate_state_name, write_immutable,
};

impl StateStore {
    /// Creates protected run directories and stores immutable plan and
    /// inventory copies.
    pub(crate) fn initialize_run(
        &self,
        run: &PackageUpdateRunV1,
        plan: &PackageUpdatePlanV1,
        inventory: &InventoryEnvelopeV1,
    ) -> Result<()> {
        run.validate()?;
        plan.validate()?;
        inventory.validate()?;
        if run.plan_id != plan.plan_id {
            bail!("run and immutable plan identities disagree");
        }
        let inventory_digest = Sha256Digest::of_canonical(
            aos_package_maintenance::MAINTENANCE_INVENTORY_ENVELOPE_V1,
            inventory,
        )?;
        if inventory_digest != plan.inventory_envelope_digest {
            bail!("run inventory snapshot disagrees with the immutable plan");
        }
        let runs = self.repository.join("runs");
        secure_directory(&runs)?;
        let directory = runs.join(run.run_id.as_str());
        secure_directory(&directory)?;
        secure_directory(&directory.join("attempts"))?;
        write_immutable(&directory, "plan.json", plan)?;
        write_immutable(&directory, "inventory.json", inventory)?;
        atomic_write(&directory, "run.json", run)
    }

    /// Atomically reserves every unit in a new campaign run.
    ///
    /// Returns `false` when the exact deterministic run was already reserved.
    ///
    /// # Errors
    ///
    /// Returns an error when another nonterminal run owns any selected unit or
    /// retained state conflicts with the deterministic run identity.
    pub(crate) fn reserve_run(
        &self,
        run: &PackageUpdateRunV1,
        plan: &PackageUpdatePlanV1,
        inventory: &InventoryEnvelopeV1,
    ) -> Result<bool> {
        self.with_repository_lock(|| {
            if let Some(existing) = self.read_run(run.run_id.as_str())? {
                if existing.plan_digest != run.plan_digest
                    || existing.plan_id != run.plan_id
                    || existing.branch != run.branch
                    || existing.worktree != run.worktree
                    || existing.base_commit != run.base_commit
                {
                    bail!("deterministic run identity is already reserved with other state");
                }
                return Ok(false);
            }
            let selected = plan
                .units
                .iter()
                .map(|unit| &unit.unit_id)
                .collect::<BTreeSet<_>>();
            for active in self
                .list_runs()?
                .into_iter()
                .filter(|candidate| !candidate.state.is_terminal())
            {
                let active_plan = self
                    .read_plan(active.plan_id.as_str())?
                    .ok_or_else(|| anyhow::anyhow!("active run plan is unavailable"))?;
                if active_plan
                    .units
                    .iter()
                    .any(|unit| selected.contains(&unit.unit_id))
                {
                    bail!(
                        "update unit {} is already reserved by active run {}",
                        active_plan
                            .units
                            .iter()
                            .find(|unit| selected.contains(&unit.unit_id))
                            .map(|unit| unit.unit_id.as_str())
                            .unwrap_or("unknown"),
                        active.run_id
                    );
                }
            }
            self.initialize_run(run, plan, inventory)?;
            Ok(true)
        })
    }

    /// Writes the rebuildable run projection after validating it.
    pub(crate) fn write_run(&self, run: &PackageUpdateRunV1) -> Result<()> {
        run.validate()?;
        let directory = self.run_directory(run.run_id.as_str())?;
        atomic_write(&directory, "run.json", run)
    }

    /// Reads one exact run projection, when present.
    pub(crate) fn read_run(&self, run_id: &str) -> Result<Option<PackageUpdateRunV1>> {
        validate_state_name(run_id, "run")?;
        let path = self.repository.join("runs").join(run_id).join("run.json");
        let Some(run) = read_optional(&path, "maintenance run")? else {
            return Ok(None);
        };
        let run: PackageUpdateRunV1 = run;
        run.validate()?;
        if run.run_id.as_str() != run_id {
            bail!("maintenance run identity does not match its path");
        }
        Ok(Some(run))
    }

    /// Lists all locally retained run projections in stable identity order.
    pub(crate) fn list_runs(&self) -> Result<Vec<PackageUpdateRunV1>> {
        let directory = self.repository.join("runs");
        let entries = match fs::read_dir(&directory) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(error).context("listing maintenance runs"),
        };
        let mut runs = Vec::new();
        for entry in entries {
            let entry = entry?;
            let metadata = entry.path().symlink_metadata()?;
            if !metadata.is_dir() || metadata.file_type().is_symlink() {
                bail!("maintenance run index contains a non-directory entry");
            }
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| anyhow::anyhow!("maintenance run identity is not UTF-8"))?;
            if let Some(run) = self.read_run(&name)? {
                runs.push(run);
            }
        }
        runs.sort_by(|left, right| left.run_id.cmp(&right.run_id));
        Ok(runs)
    }

    /// Stores the immutable exact branch and pull-request publication result.
    ///
    /// `gate_results_digest` is the canonical final gate-results digest of the
    /// verified ready candidate; the publication must bind exactly that digest.
    pub(crate) fn write_publication(
        &self,
        publication: &PullRequestPublicationV2,
        gate_results_digest: Sha256Digest,
    ) -> Result<()> {
        publication.validate()?;
        let run = self
            .read_run(publication.run_id.as_str())?
            .ok_or_else(|| anyhow::anyhow!("publication run is unavailable"))?;
        if run.candidate_commit.as_ref() != Some(&publication.head)
            || publication.gate_results_digest != gate_results_digest
        {
            bail!("publication does not match the final-gated run");
        }
        let directory = self.run_directory(publication.run_id.as_str())?;
        write_immutable(&directory, "publication.json", publication)
    }

    /// Reads and validates the immutable publication result, when present.
    ///
    /// # Errors
    ///
    /// Returns an error when the record is unreadable or malformed, uses a
    /// schema other than the current publication schema, or belongs to
    /// another run. Earlier publication schemas are not migrated; their runs
    /// must be restarted.
    pub(crate) fn read_publication(
        &self,
        run_id: &str,
    ) -> Result<Option<PullRequestPublicationV2>> {
        let path = self.run_directory(run_id)?.join("publication.json");
        let Some(document) = read_optional::<serde_json::Value>(&path, "pull-request publication")?
        else {
            return Ok(None);
        };

        // Check the schema before the closed typed decode so an earlier record
        // reports its version instead of an unknown-field error.
        let schema = document
            .get("schema")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("<missing>");
        if schema != PACKAGE_UPDATE_PR_PUBLICATION_V2 {
            bail!(
                "pull-request publication uses unsupported schema {schema}; \
                 restart the run with the current controller"
            );
        }
        let publication: PullRequestPublicationV2 =
            serde_json::from_value(document).context("decoding pull-request publication")?;
        publication.validate()?;
        if publication.run_id.as_str() != run_id {
            bail!("pull-request publication belongs to another run");
        }
        Ok(Some(publication))
    }

    /// Stores the latest exact-head read-only remote observation atomically.
    pub(crate) fn write_remote_observation(
        &self,
        observation: &PullRequestObservationV1,
    ) -> Result<()> {
        observation.validate()?;
        let publication = self
            .read_publication(observation.run_id.as_str())?
            .ok_or_else(|| anyhow::anyhow!("remote observation has no publication"))?;
        if publication.pull_request_number != observation.pull_request_number
            || publication.head != observation.head
            || publication.base_branch != observation.base_branch
        {
            bail!("remote observation does not match its exact publication");
        }
        let directory = self.run_directory(observation.run_id.as_str())?;
        atomic_write(&directory, "remote-observation.json", observation)
    }

    /// Reads and validates the latest cached remote observation, when present.
    pub(crate) fn read_remote_observation(
        &self,
        run_id: &str,
    ) -> Result<Option<PullRequestObservationV1>> {
        let path = self.run_directory(run_id)?.join("remote-observation.json");
        let Some(observation) = read_optional(&path, "pull-request observation")? else {
            return Ok(None);
        };
        let observation: PullRequestObservationV1 = observation;
        observation.validate()?;
        if observation.run_id.as_str() != run_id {
            bail!("pull-request observation belongs to another run");
        }
        Ok(Some(observation))
    }
}
