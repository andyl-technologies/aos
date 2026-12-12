//! Absent package acquisition verification for boot configuration integration tests.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context as _, Result, ensure};
use aos_deployment_format::input::EvaluationInput;

use crate::boot_configuration::retained;

use super::{AdoptionHarness, current, snapshot_host_nix};

impl AdoptionHarness {
    pub(super) async fn verify_absent_package_acquisition(
        &self,
        initial: &EvaluationInput,
        recovered: u32,
        recovered_input: &EvaluationInput,
    ) -> Result<()> {
        // A new authored option is unavailable in the retained baseline. Package
        // discovery must acquire its signed payload and module before full checking,
        // without publishing an intermediate package-only generation.
        for path in &self.fixture.acquired_runtime_payloads {
            let mut check = std::process::Command::new(&self.executable);
            aos_nix::configure_aos_nix_store(&mut check)?;
            ensure!(
                check
                    .args(["--check-validity"])
                    .arg(path)
                    .output()?
                    .status
                    .success(),
                "runtime dependency payload was not carried by the baseline: {}",
                path.display()
            );
        }
        for path in [
            &self.fixture.acquired_package,
            &self.fixture.acquired_envelope,
        ] {
            let mut check = std::process::Command::new(&self.executable);
            aos_nix::configure_aos_nix_store(&mut check)?;
            ensure!(
                !check
                    .args(["--check-validity"])
                    .arg(path)
                    .output()?
                    .status
                    .success(),
                "unbundled acquisition input was already present: {}",
                path.display()
            );
        }
        ensure!(
            !recovered_input
                .packages
                .modules
                .iter()
                .any(|module| module.name == "boot-acquired-fixture"),
            "acquired package module leaked into the image baseline"
        );

        let acquisition_registry = std::env::var_os("AOS_BOOT_ACQUISITION_REGISTRY")
            .context("actual signed acquisition registry is required")?;
        let registry: aos_registry_format::consumer::RegistryConfig =
            serde_json::from_slice(&tokio::fs::read(acquisition_registry).await?)?;
        ensure!(
            registry
                .signing
                .as_ref()
                .is_some_and(|signing| signing.required),
            "acquisition registry must enforce signature verification"
        );
        let acquisition_config = aos_registry_client::config::ApmConfig {
            registries: vec![(registry, None)],
            ..self.config.clone()
        };
        let acquisition_source = snapshot_host_nix(
            self.scratch.path(),
            "acquired-role",
            format!(
                "{{ aos.apm.desiredPackages = [\"boot-acquired-fixture\"]; aos.bootstrapFixture = {{ value = \"interrupted\"; failAfterWrite = true; stateDir = {}; }}; aos.acquiredFixture = {{ value = \"acquired-through-typed-option\"; stateDir = {}; }}; }}\n",
                aos_deployment::nix::nix_string(
                    &self.fixture.state_directory.display().to_string()
                ),
                aos_deployment::nix::nix_string(
                    &self.fixture.acquired_state_directory.display().to_string()
                ),
            ),
        )
        .await?;

        let committed_history = || -> Result<BTreeMap<_, _>> {
            aos_deployment::transaction::inspect(
                &self.profile.path.join("deployment"),
                aos_deployment::transaction::journal_limits(),
            )?
            .generations()
            .iter()
            .map(|(sequence, generation)| {
                Ok((
                    *sequence,
                    (
                        generation.content.clone(),
                        generation.outputs.clone(),
                        generation.deployment.canonical_bytes()?,
                    ),
                ))
            })
            .collect()
        };

        let generation_before_acquisition = current(&self.profile, &self.executable)?.0;
        let history_before = committed_history()?;
        let original_dispatch_count = self.read_state_file("count").await?;
        aos_package_manager::install::native::reconfigure_at(
            &acquisition_config,
            &self.profile,
            &acquisition_source,
            false,
            &self.printer,
        )
        .context("host-selected absent package acquisition")?;

        let (acquired_generation, acquired_input) = current(&self.profile, &self.executable)?;
        let history_after = committed_history()?;
        let acquired_commit = aos_package_manager::profile::deployment::committed_generation(
            &self.profile.path,
            acquired_generation,
        )?;
        let new_commits = history_after
            .keys()
            .filter(|sequence| !history_before.contains_key(sequence))
            .copied()
            .collect::<Vec<_>>();
        let previous_commits_unchanged = history_before
            .iter()
            .all(|(sequence, generation)| history_after.get(sequence) == Some(generation));
        let sequences_before = history_before.keys().copied().collect::<Vec<_>>();
        let sequences_after = history_after.keys().copied().collect::<Vec<_>>();
        ensure!(
            acquired_generation > generation_before_acquisition
                && previous_commits_unchanged
                && new_commits == [acquired_commit.sequence]
                && !aos_package_manager::profile::deployment::has_pending_deployment(
                    &self.profile.path,
                )?,
            "package acquisition did not publish exactly one committed generation: profile {generation_before_acquisition} -> {acquired_generation}, history {sequences_before:?} -> {sequences_after:?}"
        );
        eprintln!(
            "acquisition profile {generation_before_acquisition} -> {acquired_generation} (earlier recovered {recovered}); committed sequences {sequences_before:?} -> {sequences_after:?}"
        );
        ensure!(
            acquired_input
                .packages
                .artifacts
                .iter()
                .any(|artifact| Path::new(&artifact.path) == self.fixture.acquired_package)
                && acquired_input
                    .packages
                    .modules
                    .iter()
                    .any(|module| module.name == "boot-acquired-fixture")
                && acquired_input.runtime_configuration == acquisition_source.entrypoints
                && initial
                    .supplemental_inputs
                    .iter()
                    .all(|proof| acquired_input.supplemental_inputs.contains(proof)),
            "acquired generation lost its selected root, module, authored source or original proof"
        );
        ensure!(
            tokio::fs::read_to_string(self.fixture.acquired_state_directory.join("value")).await?
                == "acquired-through-typed-option"
                && tokio::fs::read_to_string(self.fixture.acquired_state_directory.join("count"))
                    .await?
                    .trim()
                    == "1"
                && self.read_state_file("count").await? == original_dispatch_count,
            "new typed package configuration did not dispatch exactly once"
        );

        let jq = acquired_input
            .packages
            .artifacts
            .iter()
            .find(|artifact| artifact.name == "jq")
            .context("acquired fixture lost its jq runtime package")?;
        let development_output = jq
            .outputs
            .get("dev")
            .context("actual jq fixture lacks its named development output")?;
        let mut check = std::process::Command::new(&self.executable);
        aos_nix::configure_aos_nix_store(&mut check)?;
        ensure!(
            !check
                .args(["--check-validity"])
                .arg(development_output)
                .output()?
                .status
                .success(),
            "unused jq development output was realized during acquisition"
        );
        retained::verify(&self.host, acquired_generation)?;
        Ok(())
    }
}
