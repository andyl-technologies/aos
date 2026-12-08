//! Run/plan inspection, retained gate-log viewing, and candidate diff handlers.

use std::collections::BTreeMap;

use anyhow::{Context as _, Result};
use aos_package_maintenance::presentation::{
    CommandCompletion, CommandData, CommandDisposition, GateLogView, PrimaryValue,
};

use crate::options::MaintainArgs;

use super::super::{
    completion, current_store, materialize, missing_object, resolve_run, run_view_completion,
};

pub(crate) fn inspect_command(
    args: &MaintainArgs,
    command: &crate::options::MaintainInspectArgs,
) -> Result<CommandCompletion> {
    let (store, _) = current_store(args)?;
    if let Some(plan_id) = &command.plan {
        let Some(plan) = store.read_plan(plan_id)? else {
            return missing_object("inspect", "immutable plan");
        };
        return completion(
            "inspect",
            CommandDisposition::Success,
            CommandData {
                plan: Some(plan),
                ..CommandData::default()
            },
            Vec::new(),
            Vec::new(),
            Vec::new(),
        );
    }
    let query = command
        .run
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("inspect requires a run or plan"))?;
    let run = resolve_run(&store, query)?;
    let mut gate_results = Vec::new();
    for phase in ["quick", "final"] {
        if let Some(results) = store.read_gate_results(run.run_id.as_str(), phase)? {
            gate_results.push(results);
        }
    }
    let selected_log = command.log.as_ref().or(command.log_file.as_ref());
    let gate_log = if let Some(gate_id) = selected_log {
        let phase = gate_results
            .iter()
            .rev()
            .find(|results| {
                results
                    .results
                    .iter()
                    .any(|result| result.gate_id == *gate_id)
            })
            .map(|results| results.phase.as_str())
            .ok_or_else(|| anyhow::anyhow!("selected gate has no retained execution"))?;
        if command.log_file.is_some() {
            store.read_gate_log(run.run_id.as_str(), phase, gate_id)?;
            let path = store.gate_log_path(run.run_id.as_str(), phase, gate_id)?;
            Some(GateLogView {
                phase: phase.to_string(),
                gate_id: gate_id.clone(),
                path: Some(
                    path.to_str()
                        .ok_or_else(|| anyhow::anyhow!("retained gate-log path is not UTF-8"))?
                        .to_string(),
                ),
                contents: None,
            })
        } else {
            let bytes = store.read_gate_log(run.run_id.as_str(), phase, gate_id)?;
            Some(GateLogView {
                phase: phase.to_string(),
                gate_id: gate_id.clone(),
                path: None,
                contents: Some(String::from_utf8_lossy(&bytes).into_owned()),
            })
        }
    } else {
        None
    };
    if command.failure {
        gate_results.retain(|results| {
            results.results.iter().any(|result| {
                result.outcome != aos_package_maintenance::workflow::GateOutcome::Success
            })
        });
    }
    let mut completion = run_view_completion("inspect", &store, run, None)?;
    completion.result.data.gate_results = gate_results;
    completion.result.data.gate_log = gate_log;
    if let Some(log) = &completion.result.data.gate_log
        && let Some(path) = &log.path
    {
        completion.result.primary_values = vec![PrimaryValue {
            name: "gateLogPath".to_string(),
            value: path.clone(),
        }];
    }
    if command.failure {
        completion
            .result
            .data
            .values
            .insert("inspectionFocus".to_string(), "failure".to_string());
    }
    CommandCompletion::new(completion.result)
}

pub(crate) fn diff_command(
    args: &MaintainArgs,
    command: &crate::options::MaintainDiffArgs,
) -> Result<CommandCompletion> {
    let (store, _) = current_store(args)?;
    let run = resolve_run(&store, &command.run)?;
    let Some(bytes) = store.read_patch(run.run_id.as_str())? else {
        return run_view_completion(
            "diff",
            &store,
            run,
            Some((
                CommandDisposition::ActionRequired,
                "This run has no retained candidate patch yet",
            )),
        );
    };
    let current = materialize::worktree_patch(std::path::Path::new(&run.worktree))?;
    let (bytes, source) = if current.is_empty() || current == bytes {
        (bytes, "retained")
    } else {
        (current, "worktree")
    };
    let patch_digest = aos_core::Sha256Digest::separated("aos.package-update-patch/v1", &bytes);
    let patch = String::from_utf8(bytes).context("candidate patch is not UTF-8")?;
    let plan = store
        .read_plan(run.plan_id.as_str())?
        .ok_or_else(|| anyhow::anyhow!("run plan is unavailable"))?;
    completion(
        "diff",
        CommandDisposition::Success,
        CommandData {
            values: BTreeMap::from([
                ("patchDigest".to_string(), patch_digest.to_string()),
                ("patchSource".to_string(), source.to_string()),
            ]),
            plan: Some(plan),
            run: Some(run),
            patch: (!command.semantic).then_some(patch),
            ..CommandData::default()
        },
        Vec::new(),
        Vec::new(),
        Vec::new(),
    )
}
