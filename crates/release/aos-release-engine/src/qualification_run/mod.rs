//! `aos maintain release step qualify-run`: one destination's qualification phase.
//!
//! The destination's profile and the plan's change scope select the cases of
//! the phase. Every case runs on its platform's native executor against the
//! exact anonymous objects of the surface under test: the staging surface for
//! the `staging` phase, the destination's own surface for `rollout` and
//! `complete`. The collected report is reviewed independently
//! (`--prepare-only`, then `--report-input` with review receipts) and signed
//! by the qualification authority: a qualification receipt for `staging`, a
//! destination-scoped admission for `rollout` (one ring) and `complete`.

mod attempt;
mod evidence;

use std::path::Path;

use anyhow::{Context as _, Result, bail};
use aos_cli_ui::output::Printer;

use crate::options::ReleaseQualifyRunArgs;

pub(super) use self::evidence::{
    QualificationPersistRequest, invoke_scenario, persist, report_filename,
    verify_executor_response,
};

/// Runs one qualification phase, cleaning up its scratch directory on success
/// and retaining it with diagnostics on failure.
pub(super) async fn run(args: &ReleaseQualifyRunArgs, printer: &Printer) -> Result<()> {
    if tokio::fs::try_exists(&args.output).await? {
        bail!(
            "qualification output already exists: {}",
            args.output.display()
        );
    }
    let parent = args
        .output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
        .to_path_buf();
    tokio::fs::create_dir_all(&parent).await?;
    let attempt_dir = tokio::task::spawn_blocking(move || {
        tempfile::Builder::new()
            .prefix(".aos-qualification-attempt-")
            .tempdir_in(&parent)
    })
    .await
    .context("joining qualification attempt tempdir worker")??;
    match attempt::run_attempt(args, printer, attempt_dir.path()).await {
        Ok(()) => {
            let close_result = tokio::task::spawn_blocking(move || attempt_dir.close())
                .await
                .context("joining qualification cleanup worker")?;
            if let Err(error) = close_result {
                printer.warning(&format!(
                    "qualification succeeded, but removing temporary attempt directory failed: {error}"
                ));
            }
            Ok(())
        }
        Err(error) => {
            let retained = attempt_dir.keep();
            let failure_path = retained.join("failure.txt");
            let failure_path_for_write = failure_path.clone();
            let diagnostics = format!("{error:#}\n");
            let write_result = tokio::task::spawn_blocking(move || {
                aos_fs::write_atomic(
                    &failure_path_for_write,
                    diagnostics.as_bytes(),
                    aos_fs::AtomicWriteOptions::new().mode(0o600),
                )
            })
            .await
            .map_err(anyhow::Error::from)
            .and_then(|res| res.map_err(anyhow::Error::from));
            if let Err(write_error) = write_result {
                eprintln!(
                    "warning: failed to write qualification failure diagnostics to {}: {write_error}",
                    failure_path.display()
                );
            }
            Err(error.context(format!(
                "qualification attempt retained at {}",
                retained.display()
            )))
        }
    }
}
