//! Content-addressed gate execution results and bounded per-gate log persistence.

use std::collections::BTreeSet;
use std::path::PathBuf;

use anyhow::{Context as _, Result, bail};
use aos_core::Sha256Digest;
use aos_package_maintenance::run::GateResultsV1;
use serde::{Deserialize, Serialize};

use super::super::StateStore;
use super::super::io::{
    atomic_write, read_bounded_regular_file, read_optional, read_required, secure_directory,
    validate_state_name, write_immutable, write_immutable_bytes,
};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct GateExecutionHead {
    digest: Sha256Digest,
}

impl StateStore {
    /// Stores one immutable gate set and its bounded per-gate logs.
    pub(crate) fn write_gate_results(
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
    pub(crate) fn read_gate_results(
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
    pub(crate) fn read_gate_log(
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
    pub(crate) fn gate_log_path(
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
}
