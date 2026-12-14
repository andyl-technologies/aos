//! Top-level native deployment application and post-commit verification entry points.

use std::fs;

use anyhow::{Context, Result, ensure};
use aos_activation::adapter::CancellationToken;
use aos_deployment::retention::NixStore;
use aos_deployment::transaction::{Transactions, journal_limits};

use super::bootstrap::RecoveredPublication;
use super::observer::deployment_observer;
use super::profile::apply_profile;
use super::trust::{persist_receipt, prepare};
use super::{EvaluationInputs, NativeDeploymentCommand};

/// Resumes pending work and applies the image-authenticated native transaction.
///
/// # Errors
/// Returns an error for invalid immutable documents, missing authentication,
/// changed NAR contents or references, journal errors, or failed effects.
pub fn apply(command: &NativeDeploymentCommand, cancellation: &CancellationToken) -> Result<()> {
    apply_in(command, cancellation, None)
}

/// Applies a native deployment after the boot consumer has validated a recovered publication.
///
/// Admission and evaluated desired content are still verified, and `recovered`
/// is compared with the current publication under its lock before committing.
///
/// # Errors
///
/// Returns an error for invalid immutable documents, missing authentication,
/// changed NAR contents or references, a publication mismatch with `recovered`,
/// journal errors, or failed resource effects.
pub fn apply_after_recovery(
    command: &NativeDeploymentCommand,
    cancellation: &CancellationToken,
    recovered: &RecoveredPublication,
) -> Result<()> {
    apply_in(command, cancellation, Some(recovered))
}

fn apply_in(
    command: &NativeDeploymentCommand,
    cancellation: &CancellationToken,
    recovered: Option<&RecoveredPublication>,
) -> Result<()> {
    let (deployment, mut admission, receipt) = prepare(command)?;
    let mut temporary_roots =
        aos_deployment::store::temp_roots::TemporaryRoots::open(&command.nix_store, cancellation)?;
    temporary_roots.retain(
        deployment.inputs().iter().cloned().chain(
            deployment
                .artifacts()
                .iter()
                .map(|artifact| artifact.path.clone()),
        ),
        cancellation,
    )?;
    fs::create_dir_all(&command.state_directory)?;
    persist_receipt(&command.state_directory.join("admissions"), &receipt)?;
    if let Some(path) = &command.profile {
        let evaluation = EvaluationInputs::read(&command.input.join("evaluation.json"))?;
        evaluation.admit(&deployment, &mut admission)?;
        return apply_profile(
            command,
            super::profile::ProfileApplyRequest {
                path,
                deployment: &deployment,
                image_admission: admission,
                image_evaluation: &evaluation,
                cancellation,
                sources: None,
                recovered,
            },
        );
    }
    let descriptor = command.input.join("evaluation.json");
    let observer = deployment_observer(&descriptor, &deployment, &mut admission, cancellation)?;
    let store = NixStore::open(
        command.nix_store.clone(),
        command.state_directory.join("roots"),
        admission,
    )?;
    let mut transactions = Transactions::open(&command.state_directory, store, journal_limits())?;
    transactions.set_observer(observer);
    transactions.restore_retention()?;
    transactions.converge(&deployment, cancellation)?;
    Ok(())
}

/// Checks that the exact native transaction durably completed without executing effects.
///
/// # Errors
/// Returns an error for invalid authority or documents, missing journals,
/// pending activation, or a committed generation that differs from the input.
pub fn verify(command: &NativeDeploymentCommand) -> Result<()> {
    let (deployment, _admission, _) = prepare(command)?;
    ensure!(
        command
            .state_directory
            .join("generations.journal")
            .is_file()
            && command.state_directory.join("effects.journal").is_file()
            && command.state_directory.join("roots").is_dir(),
        "native deployment has no durable completion state"
    );
    let transactions =
        aos_deployment::transaction::inspect(&command.state_directory, journal_limits())?;
    ensure!(
        !transactions.has_pending_work()
            && transactions.incomplete_tail_bytes() == 0
            && transactions.activation().incomplete_tail_bytes == 0,
        "native deployment still has pending activation"
    );
    let committed = transactions
        .current()
        .context("native deployment has no committed generation")?;
    ensure!(
        committed.deployment.scope() == deployment.scope()
            && (command.profile.is_some() || committed.content == deployment.id()?),
        "committed native deployment differs from requested input"
    );
    if let Some(path) = &command.profile {
        let profile = crate::profile::Profile {
            path: path.clone(),
            scope: aos_registry_client::types::ProfileScope::System,
        };
        let generation = profile
            .current_generation()?
            .context("host profile has no published generation")?;
        // Keep the shared journal lock while checking the profile mapping.
        let sequence = committed.sequence;
        ensure!(
            crate::profile::deployment::committed_generation(path, generation.number)?.sequence
                == sequence,
            "host profile pointer differs from its committed journal"
        );
    }
    Ok(())
}
