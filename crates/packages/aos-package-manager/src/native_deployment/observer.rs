//! Boundary observer projection and profile observer wiring for native deployments.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use aos_activation::adapter::CancellationToken;
use aos_deployment::document::read_descriptor_in;
use aos_deployment::input::read_evaluation_input_in;
use aos_deployment::retention::ArtifactAdmission;
use aos_deployment_format::model::Deployment;
use serde::Deserialize;

use super::EvaluationInputs;
use super::evaluate::retained_declarations;

pub(crate) fn deployment_observer(
    descriptor: &Path,
    deployment: &Deployment,
    admission: &mut impl ArtifactAdmission,
    cancellation: &CancellationToken,
) -> Result<Option<Box<dyn aos_activation::activation::BoundaryObserver>>> {
    deployment_observer_projected(descriptor, deployment, admission, None, cancellation)
}

fn deployment_observer_projected(
    descriptor: &Path,
    deployment: &Deployment,
    admission: &mut impl ArtifactAdmission,
    projected: Option<&serde_json::Value>,
    cancellation: &CancellationToken,
) -> Result<Option<Box<dyn aos_activation::activation::BoundaryObserver>>> {
    let executable = crate::install::native::packaged_path("AOS_NIX_STORE")?;
    let (descriptor, _) = read_descriptor_in(descriptor, &executable, cancellation)?;
    let input = read_evaluation_input_in(&descriptor, &executable, cancellation)?;
    ensure!(
        input.scope == deployment.scope() && input.packages == deployment.resolved(),
        "observer evaluation input differs from the admitted deployment"
    );
    let (descriptor_root, _) = aos_deployment::nix::store_root_and_suffix(&descriptor)?;
    ensure!(
        deployment
            .inputs()
            .iter()
            .any(|root| Path::new(root) == descriptor_root),
        "deployment does not retain its observer evaluation input"
    );
    let descriptor_root_str = descriptor_root
        .to_str()
        .context("descriptor root is not UTF-8")?;
    let mut observer_roots: Vec<&str> = Vec::with_capacity(1 + input.packages.modules.len());
    observer_roots.push(descriptor_root_str);
    for module in &input.packages.modules {
        observer_roots.push(&module.config_root);
    }
    admission.admit_batch(&observer_roots)?;
    EvaluationInputs::read(&descriptor)?.admit(deployment, admission)?;
    let value = match projected {
        Some(value) => value.clone(),
        None => {
            let declarations = retained_declarations(
                &input.package_envelopes,
                input.os_release.as_ref(),
                &executable,
            )?;
            let evaluation = aos_deployment::evaluation::Evaluation {
                os_release: input.os_release.clone(),
                os_requirements: declarations.os_requirements,
                package_releases: declarations.package_releases,
                module_requirements: input
                    .resolution_lock
                    .as_ref()
                    .map_or_else(Vec::new, |lock| lock.module_requirements()),
                nix_store: executable.clone(),
                library: input.library,
                scope: input.scope,
                packages: input.packages,
                configuration: input
                    .configuration
                    .into_iter()
                    .chain(input.runtime_configuration)
                    .collect(),
                retained_inputs: Vec::new(),
                evaluation_input: Some(descriptor),
            };
            let staging = tempfile::tempdir()?;
            evaluation.project_optional(
                &["aos".into(), "execution".into(), "observer".into()],
                staging.path(),
                90_000,
                cancellation,
            )?
        }
    };
    if value.is_null() {
        return Ok(None);
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields, rename_all = "camelCase")]
    struct ObserverConfiguration {
        socket_path: PathBuf,
        timeout_millis: u64,
    }
    let configuration: ObserverConfiguration = serde_json::from_value(value)?;
    ensure!(
        (1..=90_000).contains(&configuration.timeout_millis),
        "observer timeout exceeds the native bounded dispatch limit"
    );
    #[cfg(target_os = "linux")]
    {
        Ok(Some(Box::new(
            aos_activation::activation::SocketBoundaryObserver::new(
                configuration.socket_path,
                std::time::Duration::from_millis(configuration.timeout_millis),
            )?,
        )))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = configuration.socket_path;
        anyhow::bail!("native socket boundary observer is only supported on Linux")
    }
}

pub(crate) fn configure_profile_observer<S: aos_deployment::transaction::DeploymentStore>(
    consumer: &mut crate::profile::deployment::ProfileDeployment<'_, S>,
    profile: &crate::profile::Profile,
    desired: Option<(&Path, &Deployment)>,
    cancellation: &CancellationToken,
) -> Result<()> {
    configure_profile_observer_projected(consumer, profile, desired, None, cancellation)
}

pub(crate) fn configure_profile_observer_projected<
    S: aos_deployment::transaction::DeploymentStore,
>(
    consumer: &mut crate::profile::deployment::ProfileDeployment<'_, S>,
    profile: &crate::profile::Profile,
    desired: Option<(&Path, &Deployment)>,
    projected: Option<&serde_json::Value>,
    cancellation: &CancellationToken,
) -> Result<()> {
    let pending = consumer.recovery_evaluation()?;
    let selected = pending
        .as_ref()
        .map(|(path, deployment)| (path.as_path(), deployment))
        .or(desired);
    let Some((descriptor, deployment)) = selected else {
        consumer.set_observer(None);
        return Ok(());
    };
    let executable = PathBuf::from(
        std::env::var_os("AOS_NIX_STORE")
            .context("native observer requires its packaged Nix store")?,
    );
    let mut admission = crate::native_registry::VerifiedRegistryRoots::new(
        executable,
        &profile.path.join("deployment/registry-admissions"),
    )?;
    // Pending recovery always projects its original authoritative descriptor.
    // Fresh co-projection applies only to the matching desired evaluation.
    let projected = if pending.is_none() { projected } else { None };
    consumer.set_observer(deployment_observer_projected(
        descriptor,
        deployment,
        &mut admission,
        projected,
        cancellation,
    )?);
    Ok(())
}
