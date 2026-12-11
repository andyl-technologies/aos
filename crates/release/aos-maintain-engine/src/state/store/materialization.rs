//! Materialization records, preimage intents, candidate patches, and repair attempt persistence.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use anyhow::{Context as _, Result, bail};
use aos_core::Sha256Digest;
use aos_package_maintenance::agent::{AgentResultV1, AgentTaskV1};
use aos_package_maintenance::run::{MaterializationRecordV1, PackageUpdateRunV1, RepairAttemptV1};

use super::super::io::{
    MAX_STATE_DOCUMENT_BYTES, atomic_write, atomic_write_bytes, read_optional, secure_directory,
    write_immutable, write_immutable_bytes,
};
use super::super::{MaterializationPreimage, StateStore};

impl StateStore {
    /// Atomically stores deterministic attempt-zero patch and source evidence.
    pub(crate) fn write_materialization(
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
    pub(crate) fn write_materialization_intent(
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
    pub(crate) fn read_materialization_intent(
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
    pub(crate) fn read_materialization(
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
    pub(crate) fn read_patch(&self, run_id: &str) -> Result<Option<Vec<u8>>> {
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

    /// Stores one immutable untrusted adapter proposal before human acceptance.
    pub(crate) fn write_agent_proposal(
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
    pub(crate) fn read_agent_proposal(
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
    pub(crate) fn write_repair_attempt(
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
    pub(crate) fn read_repair_attempts(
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
}
