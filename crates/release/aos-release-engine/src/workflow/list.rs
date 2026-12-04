//! `aos maintain release list`: overview of every release under `work_root`.
//!
//! Lists every release directory containing `release.toml` with its release ID,
//! version, registry, global state, destination states and ring progress,
//! creation time, and pending action or wait instruction. Nothing is written.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::SystemTime;

use anyhow::Result;
use aos_cli_ui::output::Printer;
use aos_registry_format::staging::{StageRecord, StageState};
use aos_release_format::plan::ReleasePlan;
use aos_release_format::state::ReleaseState;
use serde::Serialize;

use super::super::capture;
use super::super::config::MaintainerConfig;
use super::planner::{self, Next, Options};
use super::workdir::{self, DiscoveredRelease, ReleaseActivity, WorkDir};
use super::{Session, observe, status};
use crate::options::ReleaseListArgs;

/// Summarized row for one discovered release under `work_root`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(super) struct ReleaseListRow {
    /// Immutable release identity.
    pub(super) release_id: String,
    /// Calendar version.
    pub(super) version: String,
    /// Registry identity.
    pub(super) registry: String,
    /// Global release state label.
    pub(super) state: String,
    /// Whether the release is still active (neither complete nor failed).
    pub(super) active: bool,
    /// RFC 3339 UTC creation time from `release.toml`.
    pub(super) created_at: String,
    /// Absolute work directory path.
    pub(super) work_dir: PathBuf,
    /// Destination states keyed by destination name.
    pub(super) destinations: BTreeMap<String, String>,
    /// Short summary of destination states and ring progress for table output.
    #[serde(skip_serializing)]
    pub(super) destinations_summary: String,
    /// Pending step, wait instruction, or terminal status.
    pub(super) pending: String,
}

/// Lists every release under the configured `work_root`.
///
/// # Errors
/// Returns an error when the maintainer configuration or `work_root` cannot be
/// read.
pub(super) fn run(args: &ReleaseListArgs, printer: &Printer) -> Result<()> {
    let (config_path, config) = MaintainerConfig::load(args.config.as_deref())?;
    let discovered = workdir::discover_releases(&config.work_root)?;
    let now = SystemTime::now();

    let rows: Vec<ReleaseListRow> = discovered
        .into_iter()
        .map(|entry| summarize_release(&config_path, &config, entry, now))
        .collect();

    if printer.json_if_active(&serde_json::json!({
        "schema_version": "aos.release.porcelain-list/v1",
        "work_root": config.work_root,
        "releases": rows,
    })) {
        return Ok(());
    }

    if rows.is_empty() {
        println!("No releases found under {}.", config.work_root.display());
        return Ok(());
    }

    for line in render_table(&rows) {
        println!("{line}");
    }
    Ok(())
}

/// Builds a resilient summary row for one release directory.
///
/// A malformed or foreign work directory is reported inline rather than
/// aborting the listing of other releases.
fn summarize_release(
    config_path: &std::path::Path,
    config: &MaintainerConfig,
    entry: DiscoveredRelease,
    now: SystemTime,
) -> ReleaseListRow {
    let active = matches!(entry.activity, ReleaseActivity::Active(_));
    let work_dir = entry.work.root().to_path_buf();
    let index = entry.index;

    let session = match Session::from_work(config_path.to_path_buf(), config.clone(), entry.work) {
        Ok(session) => session,
        Err(error) => {
            let state = match entry.activity {
                ReleaseActivity::Active(label) => label,
                ReleaseActivity::Completed => "complete".to_owned(),
                ReleaseActivity::Failed => "failed".to_owned(),
            };
            return ReleaseListRow {
                release_id: index.release_id,
                version: index.version,
                registry: index.registry,
                state,
                active,
                created_at: index.created_at,
                work_dir,
                destinations: BTreeMap::new(),
                destinations_summary: "-".to_owned(),
                pending: format!("unreadable: {error:#}"),
            };
        }
    };

    let observation = match observe::release(&session) {
        Ok(observation) => observation,
        Err(error) => {
            return ReleaseListRow {
                release_id: index.release_id,
                version: index.version,
                registry: index.registry,
                state: "error".to_owned(),
                active: true,
                created_at: index.created_at,
                work_dir,
                destinations: BTreeMap::new(),
                destinations_summary: "-".to_owned(),
                pending: format!("error: {error:#}"),
            };
        }
    };

    let global_state = observation.release.global.unwrap_or(ReleaseState::Planned);
    let mut destinations = BTreeMap::new();
    let mut summary_parts = Vec::new();
    let mut pending = None;

    for destination in status::ordered(&session.plan.destinations) {
        let state_label =
            destination_label(&session.work, &session.plan, &observation, destination);
        destinations.insert(destination.name.clone(), state_label.clone());
        summary_parts.push(format!("{}:{state_label}", destination.name));

        if pending.is_none() && global_state != ReleaseState::Failed {
            match observe::destination(&session, &observation, destination) {
                Ok(facts) => {
                    let options = Options {
                        accept_transaction: false,
                        ring_limit: None,
                        allow_uploaded_candidate: false,
                        now,
                    };
                    match planner::next(&observation.release, &facts, &options) {
                        Ok(Next::Run(step)) => {
                            pending = Some(format!("next: {}", step.describe(&destination.name)));
                        }
                        Ok(Next::Wait(instruction)) => {
                            pending = Some(format!("waiting: {instruction}"));
                        }
                        Ok(Next::Done(_)) => {}
                        Err(error) => {
                            pending = Some(format!("error: {error:#}"));
                        }
                    }
                }
                Err(error) => {
                    pending = Some(format!("error: {error:#}"));
                }
            }
        }
    }

    let pending = if global_state == ReleaseState::Failed {
        "failed (terminal)".to_owned()
    } else {
        pending.unwrap_or_else(|| "complete".to_owned())
    };
    let destinations_summary = if summary_parts.is_empty() {
        "-".to_owned()
    } else {
        summary_parts.join(", ")
    };

    ReleaseListRow {
        release_id: session.plan.release_id,
        version: session.plan.version,
        registry: session.plan.registry,
        state: global_state.to_string(),
        active,
        created_at: index.created_at,
        work_dir,
        destinations,
        destinations_summary,
        pending,
    }
}

/// Formats one destination's state and ring progress (for example `rolling 1/4`).
fn destination_label(
    work: &WorkDir,
    _plan: &ReleasePlan,
    observation: &observe::Observation,
    destination: &aos_release_format::plan::PlannedDestination,
) -> String {
    match observation.state_of(&destination.name) {
        Some(ReleaseState::Rolling) => {
            let advanced = observation
                .journal
                .as_ref()
                .and_then(|(_, journal)| {
                    observe::ring_receipts(work, journal, &destination.name).ok()
                })
                .map_or(0, |rings| rings.len());
            format!("rolling ({advanced}/{})", destination.rings.len())
        }
        Some(state) => state.to_string(),
        None => {
            let stage_path = work.staged_upload(&destination.name).join("stage.json");
            if stage_path.is_file()
                && let Ok(bytes) = capture::control_file(&stage_path, "candidate stage record")
                && let Ok(record) = serde_json::from_slice::<StageRecord>(&bytes)
                && record.state != StageState::Discarded
            {
                return format!("uploaded (rev {})", record.revision.revision);
            }
            "pending".to_owned()
        }
    }
}

/// Formats rows into an aligned plain-text table.
pub(super) fn render_table(rows: &[ReleaseListRow]) -> Vec<String> {
    let headers = [
        "RELEASE ID",
        "VERSION",
        "REGISTRY",
        "STATE",
        "DESTINATIONS",
        "CREATED",
        "PENDING",
    ];
    let mut widths = headers.map(str::len);
    for row in rows {
        let cells = [
            row.release_id.as_str(),
            row.version.as_str(),
            row.registry.as_str(),
            row.state.as_str(),
            row.destinations_summary.as_str(),
            row.created_at.as_str(),
            row.pending.as_str(),
        ];
        for (index, cell) in cells.iter().enumerate() {
            widths[index] = widths[index].max(cell.len());
        }
    }

    let format_row = |cells: [&str; 7]| -> String {
        format!(
            "{:<w0$}  {:<w1$}  {:<w2$}  {:<w3$}  {:<w4$}  {:<w5$}  {}",
            cells[0],
            cells[1],
            cells[2],
            cells[3],
            cells[4],
            cells[5],
            cells[6],
            w0 = widths[0],
            w1 = widths[1],
            w2 = widths[2],
            w3 = widths[3],
            w4 = widths[4],
            w5 = widths[5],
        )
    };

    let mut lines = Vec::with_capacity(rows.len() + 1);
    lines.push(format_row(headers));
    for row in rows {
        lines.push(format_row([
            &row.release_id,
            &row.version,
            &row.registry,
            &row.state,
            &row.destinations_summary,
            &row.created_at,
            &row.pending,
        ]));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_aligns_columns_across_multiple_releases() {
        let rows = vec![
            ReleaseListRow {
                release_id: "release-2026.10.0".to_owned(),
                version: "2026.10.0".to_owned(),
                registry: "andyl/main".to_owned(),
                state: "finalized".to_owned(),
                active: true,
                created_at: "2026-10-01T00:00:00Z".to_owned(),
                work_dir: PathBuf::from("/work/release-2026.10.0"),
                destinations: BTreeMap::new(),
                destinations_summary: "staging/edge:complete, production/stable:rolling (1/4)"
                    .to_owned(),
                pending: "waiting: ring 1 observation".to_owned(),
            },
            ReleaseListRow {
                release_id: "release-2026.9.0".to_owned(),
                version: "2026.9.0".to_owned(),
                registry: "andyl/main".to_owned(),
                state: "failed".to_owned(),
                active: false,
                created_at: "2026-09-01T00:00:00Z".to_owned(),
                work_dir: PathBuf::from("/work/release-2026.9.0"),
                destinations: BTreeMap::new(),
                destinations_summary: "staging/edge:pending".to_owned(),
                pending: "failed (terminal)".to_owned(),
            },
        ];

        let lines = render_table(&rows);
        assert_eq!(lines.len(), 3);
        assert!(lines[0].starts_with("RELEASE ID"));
        assert!(lines[1].contains("release-2026.10.0"));
        assert!(lines[1].contains("rolling (1/4)"));
        assert!(lines[2].contains("failed (terminal)"));
    }
}
