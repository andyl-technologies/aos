//! Repository-bound inventory, discovery, plan, run, gate, repair, and PR persistence.
//!
//! Stores content-addressed immutable snapshots alongside atomic latest-pointer
//! projections so active runs stay isolated from subsequent scans and gate
//! retries can be verified against exact SHA-256 digests.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use aos_core::Sha256Digest;
use aos_package_maintenance::PACKAGE_UPDATE_PR_PUBLICATION_V2;
use aos_package_maintenance::agent::{AgentResultV1, AgentTaskV1};
use aos_package_maintenance::discovery::DiscoverySnapshotV1;
use aos_package_maintenance::envelope::InventoryEnvelopeV1;
use aos_package_maintenance::plan::PackageUpdatePlanV1;
use aos_package_maintenance::remote::{PullRequestObservationV1, PullRequestPublicationV2};
use aos_package_maintenance::run::{
    GateResultsV1, MaterializationRecordV1, PackageUpdateRunV1, RepairAttemptV1,
};
use serde::{Deserialize, Serialize};

use super::io::{
    MAX_STATE_DOCUMENT_BYTES, atomic_write, atomic_write_bytes, read_bounded_regular_file,
    read_optional, read_required, secure_directory, validate_state_name, write_immutable,
    write_immutable_bytes,
};
use super::{MaterializationPreimage, StateStore};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct GateExecutionHead {
    digest: Sha256Digest,
}

impl StateStore {
    /// Writes the latest repository-bound inventory projection atomically and
    /// retains an immutable content-addressed copy by envelope digest.
    pub(in crate) fn write_inventory(&self, inventory: &InventoryEnvelopeV1) -> Result<()> {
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
    pub(in crate) fn read_plan_inventory(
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
    pub(in crate) fn read_inventory(&self) -> Result<Option<InventoryEnvelopeV1>> {
        let Some(value) = read_optional(&self.repository.join("inventory.json"), "inventory")?
        else {
            return Ok(None);
        };
        let inventory: InventoryEnvelopeV1 = value;
        inventory.validate()?;
        Ok(Some(inventory))
    }

    /// Writes an immutable content-addressed discovery snapshot and latest pointer.
    pub(in crate) fn write_discovery(
        &self,
        snapshot: &DiscoverySnapshotV1,
    ) -> Result<Sha256Digest> {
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
    pub(in crate) fn read_discovery(&self) -> Result<Option<DiscoverySnapshotV1>> {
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
    pub(in crate) fn write_assessment(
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
    pub(in crate) fn read_latest_assessment(
        &self,
    ) -> Result<Option<aos_assessment::evaluator::PackageAssessmentV1>> {
        read_optional(
            &self.repository.join("assessment-latest.json"),
            "package assessment",
        )
    }

    /// Stores one immutable plan beneath its deterministic plan identity.
    pub(in crate) fn write_plan(&self, plan: &PackageUpdatePlanV1) -> Result<Sha256Digest> {
        plan.validate()?;
        let plans = self.repository.join("plans");
        secure_directory(&plans)?;
        let name = format!("{}.json", plan.plan_id);
        write_immutable(&plans, &name, plan)?;
        Sha256Digest::of_canonical(aos_package_maintenance::PACKAGE_UPDATE_PLAN_V1, plan)
    }

    /// Reads an exact immutable plan identity.
    pub(in crate) fn read_plan(&self, plan_id: &str) -> Result<Option<PackageUpdatePlanV1>> {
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

    /// Creates protected run directories and stores immutable plan and
    /// inventory copies.
    pub(in crate) fn initialize_run(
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
    pub(in crate) fn reserve_run(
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
    pub(in crate) fn write_run(&self, run: &PackageUpdateRunV1) -> Result<()> {
        run.validate()?;
        let directory = self.run_directory(run.run_id.as_str())?;
        atomic_write(&directory, "run.json", run)
    }

    /// Reads one exact run projection, when present.
    pub(in crate) fn read_run(&self, run_id: &str) -> Result<Option<PackageUpdateRunV1>> {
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
    pub(in crate) fn list_runs(&self) -> Result<Vec<PackageUpdateRunV1>> {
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

    /// Atomically stores deterministic attempt-zero patch and source evidence.
    pub(in crate) fn write_materialization(
        &self,
        record: &MaterializationRecordV1,
        patch: &[u8],
    ) -> Result<()> {
        record.validate()?;
        if patch.len() as u64 > MAX_STATE_DOCUMENT_BYTES {
            bail!("materialization patch exceeds size limit");
        }
        let run = self
            .read_run(record.run_id.as_str())?
            .ok_or_else(|| anyhow::anyhow!("materialization run is unavailable"))?;
        if run.plan_id != record.plan_id || run.attempt != record.attempt {
            bail!("materialization record does not match its run");
        }
        let attempt = self
            .run_directory(record.run_id.as_str())?
            .join("attempts")
            .join(record.attempt.to_string());
        secure_directory(&attempt)?;
        atomic_write_bytes(&attempt, "patch.diff", patch)?;
        atomic_write(&attempt, "materialization.json", record)
    }

    /// Stores immutable owner preimages before the first materialization edit.
    ///
    /// # Errors
    ///
    /// Returns an error when the set is empty, oversized, unsafe, or conflicts
    /// with a previously written intent.
    pub(in crate) fn write_materialization_intent(
        &self,
        run: &PackageUpdateRunV1,
        preimages: &[MaterializationPreimage],
    ) -> Result<()> {
        if preimages.is_empty() || preimages.len() > 64 {
            bail!("materialization preimage set is empty or oversized");
        }
        let mut seen = BTreeSet::new();
        for preimage in preimages {
            if !preimage.path.starts_with("pkgs/")
                || !seen.insert(preimage.path.as_str())
                || preimage.contents.len() as u64 > MAX_STATE_DOCUMENT_BYTES
            {
                bail!("materialization preimage is unsafe or duplicated");
            }
        }
        let directory = self.run_directory(run.run_id.as_str())?.join("attempts/0");
        secure_directory(&directory)?;
        write_immutable(
            &directory,
            "materialization-intent.json",
            &preimages.to_vec(),
        )
    }

    /// Reads owner preimages retained for interrupted materialization recovery.
    ///
    /// # Errors
    ///
    /// Returns an error when retained intent state is malformed.
    pub(in crate) fn read_materialization_intent(
        &self,
        run_id: &str,
    ) -> Result<Option<Vec<MaterializationPreimage>>> {
        let path = self
            .run_directory(run_id)?
            .join("attempts/0/materialization-intent.json");
        let Some(preimages): Option<Vec<MaterializationPreimage>> =
            read_optional(&path, "materialization intent")?
        else {
            return Ok(None);
        };
        if preimages.is_empty() || preimages.len() > 64 {
            bail!("materialization intent is empty or oversized");
        }
        let mut seen = BTreeSet::new();
        for preimage in &preimages {
            let path = Path::new(&preimage.path);
            if !preimage.path.starts_with("pkgs/")
                || path.is_absolute()
                || path.components().any(|component| {
                    matches!(
                        component,
                        std::path::Component::ParentDir
                            | std::path::Component::CurDir
                            | std::path::Component::RootDir
                    )
                })
                || !seen.insert(preimage.path.as_str())
                || preimage.contents.len() as u64 > MAX_STATE_DOCUMENT_BYTES
            {
                bail!("materialization intent contains an unsafe preimage");
            }
        }
        Ok(Some(preimages))
    }

    /// Reads deterministic materialization evidence for a run, when present.
    pub(in crate) fn read_materialization(
        &self,
        run_id: &str,
    ) -> Result<Option<MaterializationRecordV1>> {
        let path = self
            .run_directory(run_id)?
            .join("attempts/0/materialization.json");
        let Some(record) = read_optional(&path, "materialization record")? else {
            return Ok(None);
        };
        let record: MaterializationRecordV1 = record;
        record.validate()?;
        if record.run_id.as_str() != run_id {
            bail!("materialization record belongs to another run");
        }
        Ok(Some(record))
    }

    /// Reads the retained cumulative canonical patch for the current attempt.
    pub(in crate) fn read_patch(&self, run_id: &str) -> Result<Option<Vec<u8>>> {
        let run = self
            .read_run(run_id)?
            .ok_or_else(|| anyhow::anyhow!("patch run is unavailable"))?;
        let path = self
            .run_directory(run_id)?
            .join("attempts")
            .join(run.attempt.to_string())
            .join("patch.diff");
        match path.symlink_metadata() {
            Ok(metadata) => {
                if !metadata.is_file()
                    || metadata.file_type().is_symlink()
                    || metadata.len() > MAX_STATE_DOCUMENT_BYTES
                {
                    bail!("retained maintenance patch is unsafe or oversized");
                }
                Ok(Some(fs::read(path)?))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error).context("inspecting retained maintenance patch"),
        }
    }

    /// Stores one immutable gate set and its bounded per-gate logs.
    pub(in crate) fn write_gate_results(
        &self,
        record: &GateResultsV1,
        logs: &[(String, Vec<u8>)],
    ) -> Result<()> {
        record.validate()?;
        let attempt = self
            .run_directory(record.run_id.as_str())?
            .join("attempts")
            .join(record.attempt.to_string());
        secure_directory(&attempt)?;
        let digest = Sha256Digest::of_canonical(
            aos_package_maintenance::PACKAGE_UPDATE_GATE_RESULTS_V1,
            record,
        )?;
        let phase_directory = attempt.join("gates").join(&record.phase);
        secure_directory(&phase_directory)?;
        let execution = phase_directory.join(digest.hex());
        secure_directory(&execution)?;
        let log_directory = execution.join("logs");
        secure_directory(&log_directory)?;
        if logs.len() != record.results.len() {
            bail!("gate log set does not match result set");
        }
        let mut retained = BTreeSet::new();
        for (name, bytes) in logs {
            validate_state_name(name, "gate")?;
            if bytes.len() > 8 * 1024 * 1024 {
                bail!("gate log exceeds size limit");
            }
            let result = record
                .results
                .iter()
                .find(|result| result.gate_id == *name)
                .ok_or_else(|| anyhow::anyhow!("gate log identity is absent from result set"))?;
            let bytes_len = u64::try_from(bytes.len()).context("gate log length overflow")?;
            let digest = Sha256Digest::separated("aos.package-update-gate-log/v1", bytes);
            if !retained.insert(name)
                || result.log_bytes != bytes_len
                || result.log_digest != digest
            {
                bail!("gate log bytes disagree with retained result evidence");
            }
            write_immutable_bytes(&log_directory, &format!("{name}.log"), bytes)?;
        }
        write_immutable(&execution, "results.json", record)?;
        atomic_write(
            &phase_directory,
            "latest.json",
            &GateExecutionHead { digest },
        )
    }

    /// Reads and validates the atomically selected gate set for the current attempt.
    pub(in crate) fn read_gate_results(
        &self,
        run_id: &str,
        phase: &str,
    ) -> Result<Option<GateResultsV1>> {
        if !matches!(phase, "quick" | "final") {
            bail!("gate phase is invalid");
        }
        let run = self
            .read_run(run_id)?
            .ok_or_else(|| anyhow::anyhow!("gate run is unavailable"))?;
        let directory = self
            .run_directory(run_id)?
            .join("attempts")
            .join(run.attempt.to_string())
            .join("gates")
            .join(phase);
        let Some(head): Option<GateExecutionHead> =
            read_optional(&directory.join("latest.json"), "gate execution head")?
        else {
            return Ok(None);
        };
        let digest = head.digest.hex();
        let execution = directory.join(&digest);
        let metadata = execution
            .symlink_metadata()
            .context("inspecting retained gate execution")?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            bail!("retained gate execution path is unsafe");
        }
        let record: GateResultsV1 = read_required(&execution.join("results.json"), "gate results")?;
        record.validate()?;
        if record.run_id.as_str() != run_id
            || record.phase != phase
            || record.attempt != run.attempt
        {
            bail!("gate results do not match their state path");
        }
        let actual = Sha256Digest::of_canonical(
            aos_package_maintenance::PACKAGE_UPDATE_GATE_RESULTS_V1,
            &record,
        )?;
        if actual != head.digest {
            bail!("gate result content digest disagrees with its state path");
        }
        Ok(Some(record))
    }

    /// Reads one retained bounded gate log for the current attempt.
    pub(in crate) fn read_gate_log(
        &self,
        run_id: &str,
        phase: &str,
        gate_id: &str,
    ) -> Result<Vec<u8>> {
        let path = self.gate_log_path(run_id, phase, gate_id)?;
        let bytes = read_bounded_regular_file(&path, 8 * 1024 * 1024, "gate log")?;
        let results = self
            .read_gate_results(run_id, phase)?
            .ok_or_else(|| anyhow::anyhow!("gate execution is unavailable"))?;
        let result = results
            .results
            .iter()
            .find(|result| result.gate_id == gate_id)
            .ok_or_else(|| anyhow::anyhow!("gate is absent from the retained execution"))?;
        let length = u64::try_from(bytes.len()).context("gate log length overflow")?;
        let digest = Sha256Digest::separated("aos.package-update-gate-log/v1", &bytes);
        if result.log_bytes != length || result.log_digest != digest {
            bail!("retained gate log disagrees with result evidence");
        }
        Ok(bytes)
    }

    /// Resolves one validated retained gate-log path without reading it.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid identity, missing run, or unsafe log.
    pub(in crate) fn gate_log_path(
        &self,
        run_id: &str,
        phase: &str,
        gate_id: &str,
    ) -> Result<PathBuf> {
        if !matches!(phase, "quick" | "final") {
            bail!("gate phase is invalid");
        }
        validate_state_name(gate_id, "gate")?;
        let run = self
            .read_run(run_id)?
            .ok_or_else(|| anyhow::anyhow!("gate run is unavailable"))?;
        let results = self
            .read_gate_results(run_id, phase)?
            .ok_or_else(|| anyhow::anyhow!("gate execution is unavailable"))?;
        if !results
            .results
            .iter()
            .any(|result| result.gate_id == gate_id)
        {
            bail!("gate is absent from the retained execution");
        }
        let digest = Sha256Digest::of_canonical(
            aos_package_maintenance::PACKAGE_UPDATE_GATE_RESULTS_V1,
            &results,
        )?;
        let path = self
            .run_directory(run_id)?
            .join("attempts")
            .join(run.attempt.to_string())
            .join("gates")
            .join(phase)
            .join(digest.hex())
            .join("logs")
            .join(format!("{gate_id}.log"));
        let metadata = path
            .symlink_metadata()
            .context("inspecting retained gate log")?;
        if !metadata.is_file()
            || metadata.file_type().is_symlink()
            || metadata.len() > 8 * 1024 * 1024
        {
            bail!("retained gate log is unsafe or oversized");
        }
        Ok(path)
    }

    /// Stores one immutable untrusted adapter proposal before human acceptance.
    pub(in crate) fn write_agent_proposal(
        &self,
        task: &AgentTaskV1,
        result: &AgentResultV1,
    ) -> Result<()> {
        task.validate()?;
        result.validate_for(task)?;
        let run = self
            .read_run(task.run_id.as_str())?
            .ok_or_else(|| anyhow::anyhow!("repair run is unavailable"))?;
        if task.plan_id != run.plan_id || task.attempt != run.attempt.saturating_add(1) {
            bail!("repair proposal does not match the current run generation");
        }
        let directory = self
            .run_directory(task.run_id.as_str())?
            .join("proposals")
            .join(task.attempt.to_string());
        secure_directory(&directory)?;
        write_immutable(&directory, "task.json", task)?;
        write_immutable(&directory, "result.json", result)
    }

    /// Reads the pending proposal for the next attempt, when one exists.
    pub(in crate) fn read_agent_proposal(
        &self,
        run: &PackageUpdateRunV1,
    ) -> Result<Option<(AgentTaskV1, AgentResultV1)>> {
        let attempt = run.attempt.saturating_add(1);
        let directory = self
            .run_directory(run.run_id.as_str())?
            .join("proposals")
            .join(attempt.to_string());
        let Some(task) = read_optional(&directory.join("task.json"), "repair-agent task")? else {
            return Ok(None);
        };
        let task: AgentTaskV1 = task;
        task.validate()?;
        let result: AgentResultV1 =
            read_optional(&directory.join("result.json"), "repair-agent result")?
                .ok_or_else(|| anyhow::anyhow!("repair proposal is missing its result"))?;
        result.validate_for(&task)?;
        if task.run_id != run.run_id || task.plan_id != run.plan_id || task.attempt != attempt {
            bail!("repair proposal state path disagrees with its identity");
        }
        Ok(Some((task, result)))
    }

    /// Stores one accepted repair attempt and its cumulative candidate patch.
    pub(in crate) fn write_repair_attempt(
        &self,
        run: &PackageUpdateRunV1,
        record: &RepairAttemptV1,
        patch: &[u8],
    ) -> Result<()> {
        record.validate()?;
        if record.run_id != run.run_id
            || record.plan_id != run.plan_id
            || record.parent_attempt != run.attempt
            || patch.len() as u64 > MAX_STATE_DOCUMENT_BYTES
            || Sha256Digest::separated("aos.package-update-patch/v1", patch)
                != record.candidate_digest
        {
            bail!("repair attempt does not match its run or retained candidate");
        }
        let directory = self
            .run_directory(run.run_id.as_str())?
            .join("attempts")
            .join(record.attempt.to_string());
        secure_directory(&directory)?;
        write_immutable_bytes(&directory, "patch.diff", patch)?;
        write_immutable(&directory, "repair.json", record)
    }

    /// Reads the complete ordered accepted repair lineage for one run.
    ///
    /// # Errors
    ///
    /// Returns an error when an expected attempt is absent, malformed, or
    /// does not form the run's exact monotonic lineage.
    pub(in crate) fn read_repair_attempts(
        &self,
        run: &PackageUpdateRunV1,
    ) -> Result<Vec<RepairAttemptV1>> {
        let mut records = Vec::with_capacity(run.attempt as usize);
        for attempt in 1..=run.attempt {
            let path = self
                .run_directory(run.run_id.as_str())?
                .join("attempts")
                .join(attempt.to_string())
                .join("repair.json");
            let record: RepairAttemptV1 = read_optional(&path, "repair attempt")?
                .ok_or_else(|| anyhow::anyhow!("repair attempt {attempt} is missing"))?;
            record.validate()?;
            if record.run_id != run.run_id
                || record.plan_id != run.plan_id
                || record.attempt != attempt
                || record.parent_attempt.checked_add(1) != Some(attempt)
            {
                bail!("repair attempt lineage disagrees with its run");
            }
            records.push(record);
        }
        Ok(records)
    }

    /// Stores the immutable exact branch and pull-request publication result.
    ///
    /// `gate_results_digest` is the canonical final gate-results digest of the
    /// verified ready candidate; the publication must bind exactly that digest.
    pub(in crate) fn write_publication(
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
    pub(in crate) fn read_publication(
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
    pub(in crate) fn write_remote_observation(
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
    pub(in crate) fn read_remote_observation(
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
