//! Source-built bridge acceptance over real Nix admission and native journals.
//!
//! The fixture models a committed provisioning receipt without partitioning a
//! disk. Host source capture, evaluation, profile publication, handler dispatch,
//! operator replacement and interrupted recovery use their production paths.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, ensure};
use aos_activation::adapter::CancellationToken;
use aos_core::Sha256Digest;
use aos_deployment_format::input::EvaluationInput;
use aos_package_manager::native_deployment::NativeDeploymentCommand;
use aos_package_manager::profile::Profile;
use aos_package_manager::runtime_modules::RuntimeModuleSnapshot;
use aos_registry_client::types::ProfileScope;
use serde::Deserialize;

use super::{capture, reader, retained};

#[derive(Deserialize)]
struct Fixture {
    #[serde(rename = "hostBundle")]
    host: PathBuf,
    #[serde(rename = "initrdBundle")]
    initrd: PathBuf,
    binding: PathBuf,
    library: PathBuf,
    #[serde(rename = "acquiredPackage")]
    acquired_package: PathBuf,
    #[serde(rename = "acquiredEnvelope")]
    acquired_envelope: PathBuf,
    #[serde(rename = "acquiredRuntimePayloads")]
    acquired_runtime_payloads: Vec<PathBuf>,
    #[serde(rename = "stateDirectory")]
    state_directory: PathBuf,
    #[serde(rename = "acquiredStateDirectory")]
    acquired_state_directory: PathBuf,
}

fn command(
    input: &Path,
    state: &Path,
    profile: Option<PathBuf>,
    executable: &Path,
) -> Result<NativeDeploymentCommand> {
    let digest = aos_package_manager::native_deployment::read_regular_document(
        &input.join("admission-sha256"),
    )?;
    Ok(NativeDeploymentCommand {
        input: input.into(),
        state_directory: state.into(),
        profile,
        nix_store: executable.into(),
        admission: input.join("admission.json"),
        admission_sha256: Sha256Digest::parse(
            std::str::from_utf8(&digest)?.trim_end_matches('\n'),
        )?,
    })
}

async fn snapshot_host_nix(
    scratch: &Path,
    name: &str,
    host_nix: String,
) -> Result<RuntimeModuleSnapshot> {
    let worktree = scratch.join(name);
    tokio::fs::create_dir(&worktree).await?;
    tokio::fs::write(worktree.join("host.nix"), host_nix).await?;
    let scratch = scratch.to_path_buf();
    tokio::task::spawn_blocking(move || {
        aos_package_manager::runtime_modules::snapshot(&worktree, &scratch, false)
    })
    .await
    .context("joining runtime module snapshot task")?
}

fn current(profile: &Profile, executable: &Path) -> Result<(u32, EvaluationInput)> {
    let number =
        aos_package_manager::profile::deployment::current_committed_generation(&profile.path)?
            .context("native fixture profile has no committed generation")?;
    let committed =
        aos_package_manager::profile::deployment::committed_generation(&profile.path, number)?;
    let (_, input) = aos_package_manager::native_deployment::read_retained_evaluation_in(
        &profile.path.join(format!("gen-{number}/evaluation.json")),
        &committed.deployment,
        executable,
        &CancellationToken::default(),
    )?;
    Ok((number, input))
}

#[derive(Debug, PartialEq, Eq)]
enum FixtureEntry {
    Directory,
    File(Vec<u8>),
    Symlink(PathBuf),
}

// Preserve the whole publication and handler state, including absent files.
// Links are recorded without following them into immutable store artifacts.
fn verification_state_blocking(
    profile_path: &Path,
    state: &Path,
) -> Result<BTreeMap<PathBuf, FixtureEntry>> {
    fn record(path: &Path, entries: &mut BTreeMap<PathBuf, FixtureEntry>) -> Result<()> {
        let metadata = fs::symlink_metadata(path)?;
        let entry = if metadata.file_type().is_symlink() {
            FixtureEntry::Symlink(fs::read_link(path)?)
        } else if metadata.is_dir() {
            for child in fs::read_dir(path)? {
                record(&child?.path(), entries)?;
            }
            FixtureEntry::Directory
        } else {
            ensure!(metadata.is_file(), "unexpected fixture state file type");
            FixtureEntry::File(fs::read(path)?)
        };
        entries.insert(path.to_path_buf(), entry);
        Ok(())
    }

    let mut entries = BTreeMap::new();
    record(profile_path, &mut entries)?;
    record(state, &mut entries)?;
    Ok(entries)
}

async fn verification_state(
    profile: &Profile,
    state: &Path,
) -> Result<BTreeMap<PathBuf, FixtureEntry>> {
    let profile_path = profile.path.clone();
    let state_path = state.to_path_buf();
    tokio::task::spawn_blocking(move || verification_state_blocking(&profile_path, &state_path))
        .await
        .context("joining verification state snapshot task")?
}

struct AdoptionHarness {
    fixture: Fixture,
    executable: PathBuf,
    cancellation: CancellationToken,
    scratch: tempfile::TempDir,
    profile: Profile,
    host: NativeDeploymentCommand,
    initrd: NativeDeploymentCommand,
    config: aos_registry_client::config::ApmConfig,
    printer: aos_cli_ui::output::Printer,
}

impl AdoptionHarness {
    async fn open() -> Result<Self> {
        let fixture_path = std::env::var_os("AOS_BOOT_CONFIGURATION_FIXTURE")
            .context("source-built boot fixture is required")?;
        let fixture: Fixture = serde_json::from_slice(&tokio::fs::read(fixture_path).await?)?;
        ensure!(
            std::env::var_os("AOS_PACKAGE_MODULE_LIBRARY").as_deref()
                == Some(fixture.library.as_os_str()),
            "gate must pin the fixture's actual native module library"
        );
        let executable = PathBuf::from(
            std::env::var_os("AOS_NIX_STORE").context("source-built store is required")?,
        );
        let cancellation = CancellationToken::default();
        let scratch = tempfile::tempdir()?;
        let profile = Profile::open_at(scratch.path().join("profile"), ProfileScope::System)?;
        let host = command(
            &fixture.host,
            &profile.path.join("deployment"),
            Some(profile.path.clone()),
            &executable,
        )?;
        let mut initrd = command(
            &fixture.initrd,
            &scratch.path().join("initrd"),
            None,
            &executable,
        )?;
        // The image preserves this directory alias and its original immutable
        // member symlinks. Read the committed decision through that actual layout.
        let received_initrd = scratch.path().join("received-initrd");
        tokio::fs::symlink(&fixture.initrd, &received_initrd).await?;
        initrd.input = received_initrd;
        initrd.admission = initrd.input.join("admission.json");
        let config = aos_registry_client::config::ApmConfig {
            settings: Default::default(),
            registries: Vec::new(),
            scope: ProfileScope::System,
        };
        let printer = aos_cli_ui::output::Printer::new(0, true, false);
        Ok(Self {
            fixture,
            executable,
            cancellation,
            scratch,
            profile,
            host,
            initrd,
            config,
            printer,
        })
    }

    async fn snapshot_source(
        &self,
        name: &str,
        value: &str,
        fail: bool,
    ) -> Result<RuntimeModuleSnapshot> {
        let host_nix = format!(
            "{{ aos.bootstrapFixture = {{ value = {}; failAfterWrite = {}; stateDir = {}; }}; }}\n",
            aos_deployment::nix::nix_string(value),
            if fail { "true" } else { "false" },
            aos_deployment::nix::nix_string(&self.fixture.state_directory.display().to_string())
        );
        snapshot_host_nix(self.scratch.path(), name, host_nix).await
    }

    async fn read_generation_receipt(&self, generation: u32) -> Result<(Vec<u8>, PathBuf)> {
        let directory = self.profile.path.join(format!("gen-{generation}"));
        let marker = tokio::fs::read(directory.join("native-deployment.json")).await?;
        let descriptor = tokio::fs::read_link(directory.join("evaluation.json")).await?;
        Ok((marker, descriptor))
    }

    async fn read_state_file(&self, name: &str) -> Result<String> {
        Ok(tokio::fs::read_to_string(self.fixture.state_directory.join(name)).await?)
    }

    async fn state_snapshot(&self) -> Result<BTreeMap<PathBuf, FixtureEntry>> {
        verification_state(&self.profile, &self.fixture.state_directory).await
    }

    async fn verify_initial_metadata_adoption(&self) -> Result<(u32, EvaluationInput)> {
        ensure!(
            reader::read_initial_in(&self.host, &self.initrd, &self.fixture.binding).is_err(),
            "uncommitted initrd output was accepted as bootstrap authority"
        );
        aos_package_manager::native_deployment::apply(&self.initrd, &self.cancellation)?;
        ensure!(
            aos_package_manager::native_deployment::recover_profile_publication(
                &self.host,
                &self.cancellation,
            )?
            .is_none(),
            "a committed initrd must not fabricate a host generation"
        );

        let mut invalid: serde_json::Value =
            serde_json::from_slice(&tokio::fs::read(&self.fixture.binding).await?)?;
        invalid["effect"] = serde_json::Value::String("0".repeat(64));
        let invalid_binding = self.scratch.path().join("invalid-binding.json");
        tokio::fs::write(&invalid_binding, serde_json::to_vec(&invalid)?).await?;
        ensure!(
            reader::read_initial_in(&self.host, &self.initrd, &invalid_binding).is_err()
                && aos_package_manager::profile::deployment::current_committed_generation(
                    &self.profile.path,
                )?
                .is_none()
                && !tokio::fs::try_exists(self.fixture.state_directory.join("value")).await?,
            "an unrelated result binding dispatched a host effect"
        );

        let verified = reader::read_initial_in(&self.host, &self.initrd, &self.fixture.binding)?;
        capture::apply(&self.host, verified, &self.cancellation)?;
        let (first, initial) = current(&self.profile, &self.executable)?;
        retained::verify(&self.host, first)?;
        ensure!(
            self.read_state_file("value").await? == "authorized-observed-fixture",
            "first live host effect did not use the authorized metadata source"
        );
        ensure!(
            self.read_state_file("count").await?.trim() == "1",
            "initial host effect was dispatched more than once"
        );
        let adopted = initial.runtime_configuration.clone();
        ensure!(
            adopted.len() == 1 && !initial.supplemental_inputs.is_empty(),
            "first profile did not retain the accepted runtime source and original proof"
        );

        let original = reader::read_initial_in(&self.host, &self.initrd, &self.fixture.binding)?;
        let (initial_marker, initial_descriptor) = self.read_generation_receipt(first).await?;
        let original_transaction: serde_json::Value =
            serde_json::from_slice(&aos_deployment::document::read_immutable_document_in(
                &self.host.input.join("transaction.json"),
                &self.executable,
                &self.cancellation,
            )?)?;
        let composed_transaction: serde_json::Value = serde_json::from_slice(
            &aos_package_manager::profile::deployment::committed_generation(
                &self.profile.path,
                first,
            )?
            .deployment
            .canonical_bytes()?,
        )?;
        ensure!(
            original_transaction["graph"] != composed_transaction["graph"],
            "fixture must verify a metadata-composed graph distinct from the original image graph"
        );

        let before_verify = self.state_snapshot().await?;
        super::run_host_command(&self.host, true)
            .context("verifying the committed metadata-composed host deployment")?;
        ensure!(
            self.state_snapshot().await? == before_verify,
            "host verification mutated publications, journals, or actual handler state"
        );

        // Reusing the identical authority exercises the generic committed branch
        // without repeating the already completed host dispatch.
        capture::apply(&self.host, original, &self.cancellation)?;
        let (repeat_marker, repeat_descriptor) = self.read_generation_receipt(first).await?;
        ensure!(
            current(&self.profile, &self.executable)?.0 == first
                && repeat_marker == initial_marker
                && repeat_descriptor == initial_descriptor
                && self.read_state_file("count").await?.trim() == "1",
            "repeat bootstrap changed the generation or duplicated a host dispatch"
        );

        Ok((first, initial))
    }

    async fn verify_operator_switch_and_drift_repair(
        &self,
        initial: &EvaluationInput,
    ) -> Result<()> {
        let unavailable = snapshot_host_nix(
            self.scratch.path(),
            "unavailable-package",
            "{ aos.apm.desiredPackages = [\"unavailable-bootstrap-package\"]; aos.bootstrapFixture.value = \"must-not-dispatch\"; }\n"
                .to_owned(),
        )
        .await?;
        let count_before = self.read_state_file("count").await?;
        let generation_before = current(&self.profile, &self.executable)?.0;
        ensure!(
            aos_package_manager::install::native::reconfigure_at(
                &self.config,
                &self.profile,
                &unavailable,
                false,
                &self.printer,
            )
            .is_err(),
            "configuration acquired an unavailable package"
        );
        ensure!(
            current(&self.profile, &self.executable)?.0 == generation_before
                && self.read_state_file("count").await? == count_before
                && !aos_package_manager::profile::deployment::has_pending_deployment(
                    &self.profile.path,
                )?,
            "failed package acquisition changed the generation or dispatched effects"
        );

        let operator = self.snapshot_source("operator", "operator", false).await?;
        aos_package_manager::install::native::reconfigure_at(
            &self.config,
            &self.profile,
            &operator,
            false,
            &self.printer,
        )
        .context("normal operator switch after verified metadata adoption")?;
        let (changed, changed_input) = current(&self.profile, &self.executable)?;
        ensure!(
            changed_input.runtime_configuration == operator.entrypoints
                && changed_input.supplemental_inputs == initial.supplemental_inputs,
            "normal operator switch discarded source custody or failed to replace its role"
        );
        retained::verify(&self.host, changed)?;
        ensure!(
            aos_package_manager::native_deployment::recover_profile_publication(
                &self.host,
                &self.cancellation,
            )?
            .map(|publication| publication.generation)
                == Some(changed),
            "boot recovery lost the committed operator generation"
        );

        let (changed_marker, changed_descriptor) = self.read_generation_receipt(changed).await?;
        let unchanged_count = self.read_state_file("count").await?;
        let before_verify = self.state_snapshot().await?;
        super::run_host_command(&self.host, true)
            .context("verifying the committed operator-composed host deployment")?;
        ensure!(
            self.state_snapshot().await? == before_verify,
            "operator host verification changed committed authority or dispatched a handler"
        );

        super::run_host_command(&self.host, false)?;
        let (rebooted_generation, rebooted) = current(&self.profile, &self.executable)?;
        let (rebooted_marker, rebooted_descriptor) = self.read_generation_receipt(changed).await?;
        ensure!(
            rebooted_generation == changed
                && rebooted_marker == changed_marker
                && rebooted_descriptor == changed_descriptor
                && self.read_state_file("count").await? == unchanged_count
                && rebooted.runtime_configuration == operator.entrypoints
                && self.read_state_file("value").await? == "operator",
            "unchanged boot changed the generation, dispatched again, or replaced operator sources"
        );

        // A retained receipt is insufficient after live drift: reconciliation must
        // observe the resource and repair it without changing desired authority.
        tokio::fs::write(self.fixture.state_directory.join("value"), "external-drift").await?;
        super::run_host_command(&self.host, false)?;
        let (repaired_marker, repaired_descriptor) = self.read_generation_receipt(changed).await?;
        ensure!(
            current(&self.profile, &self.executable)?.0 == changed
                && repaired_marker == changed_marker
                && repaired_descriptor == changed_descriptor
                && self.read_state_file("value").await? == "operator"
                && self.read_state_file("count").await?.trim().parse::<u64>()?
                    == unchanged_count.trim().parse::<u64>()? + 1,
            "boot failed to repair live drift within the existing generation"
        );
        Ok(())
    }

    async fn verify_interrupted_activation_recovery(
        &self,
        initial: &EvaluationInput,
    ) -> Result<(u32, EvaluationInput)> {
        let interrupted = self
            .snapshot_source("interrupted", "interrupted", true)
            .await?;
        ensure!(
            aos_package_manager::install::native::reconfigure_at(
                &self.config,
                &self.profile,
                &interrupted,
                false,
                &self.printer,
            )
            .is_err(),
            "fixture did not interrupt activation after its actual side effect"
        );
        ensure!(
            aos_package_manager::profile::deployment::has_pending_deployment(&self.profile.path)?,
            "interrupted side effect has no native recovery intent"
        );

        let count = self.read_state_file("count").await?;
        let before_verify = self.state_snapshot().await?;
        ensure!(
            super::run_host_command(&self.host, true).is_err(),
            "host verification accepted an interrupted package activation"
        );
        ensure!(
            self.state_snapshot().await? == before_verify
                && aos_package_manager::profile::deployment::has_pending_deployment(
                    &self.profile.path,
                )?,
            "host verification resumed or changed the original pending package activation"
        );

        let effects_path = self.profile.path.join("deployment/effects.journal");
        let before_recovery = aos_activation::activation::inspect(
            &effects_path,
            aos_deployment::transaction::journal_limits(),
        )?;
        let begin_count = before_recovery
            .records
            .iter()
            .filter(|record| record.event == "begin")
            .count();
        super::run_host_command(&self.host, false)
            .context("recovering the interrupted package through the production boot path")?;
        let after_recovery = aos_activation::activation::inspect(
            &effects_path,
            aos_deployment::transaction::journal_limits(),
        )?;
        ensure!(
            after_recovery.pending.is_none()
                && after_recovery.restoration.is_none()
                && after_recovery
                    .records
                    .iter()
                    .filter(|record| record.event == "begin")
                    .count()
                    == begin_count,
            "package boot recovery started an extra live reconciliation"
        );

        let recovered = current(&self.profile, &self.executable)?.0;
        ensure!(
            !aos_package_manager::profile::deployment::has_pending_deployment(&self.profile.path)?
                && self.read_state_file("count").await? == count,
            "recovery repeated the observed completed side effect"
        );
        retained::verify(&self.host, recovered)?;
        let (_, recovered_input) = current(&self.profile, &self.executable)?;
        ensure!(
            recovered_input.runtime_configuration == interrupted.entrypoints
                && recovered_input.supplemental_inputs == initial.supplemental_inputs,
            "recovery did not retain the admitted operator source and original authorization"
        );

        super::run_host_command(&self.host, false)?;
        ensure!(
            current(&self.profile, &self.executable)?.0 == recovered
                && self.read_state_file("count").await? == count,
            "post-recovery boot changed the generation or repeated a completed operation"
        );

        Ok((recovered, recovered_input))
    }

    async fn verify_interrupted_reconciliation_recovery(&self, recovered: u32) -> Result<()> {
        let (recovered_marker, recovered_descriptor) =
            self.read_generation_receipt(recovered).await?;
        // The committed source deliberately fails once after writing. Reset that
        // real fixture resource and introduce drift to interrupt fresh reconciliation.
        tokio::fs::remove_file(self.fixture.state_directory.join("failed-once")).await?;
        tokio::fs::write(
            self.fixture.state_directory.join("value"),
            "reconciliation-drift",
        )
        .await?;
        ensure!(
            aos_package_manager::native_deployment::apply(&self.host, &self.cancellation).is_err()
                && aos_package_manager::profile::deployment::has_pending_deployment(
                    &self.profile.path,
                )?,
            "fixture did not durably interrupt reconciliation after its live side effect"
        );

        let effects_path = self.profile.path.join("deployment/effects.journal");
        let pending_inspection = aos_activation::activation::inspect(
            &effects_path,
            aos_deployment::transaction::journal_limits(),
        )?;
        ensure!(
            pending_inspection.pending.is_some(),
            "interrupted reconciliation omitted its exact dispatch intent"
        );
        let count_after_interruption = self.read_state_file("count").await?;
        let begin_count = pending_inspection
            .records
            .iter()
            .filter(|record| record.event == "begin")
            .count();

        let before_verify = self.state_snapshot().await?;
        ensure!(
            super::run_host_command(&self.host, true).is_err(),
            "host verification accepted an interrupted reconciliation"
        );
        ensure!(
            self.state_snapshot().await? == before_verify
                && aos_package_manager::profile::deployment::has_pending_deployment(
                    &self.profile.path,
                )?,
            "host verification consumed or changed the original pending reconciliation"
        );

        let publication = aos_package_manager::native_deployment::recover_profile_publication(
            &self.host,
            &self.cancellation,
        )?
        .context("pending reconciliation lost its committed publication")?;
        ensure!(
            publication.generation == recovered
                && aos_package_manager::profile::deployment::has_pending_deployment(
                    &self.profile.path,
                )?,
            "publication recovery consumed the pending live reconciliation"
        );
        retained::verify(&self.host, publication.generation)?;

        aos_package_manager::native_deployment::apply(&self.host, &self.cancellation)?;
        let completed_inspection = aos_activation::activation::inspect(
            &effects_path,
            aos_deployment::transaction::journal_limits(),
        )?;
        let (final_marker, final_descriptor) = self.read_generation_receipt(recovered).await?;
        ensure!(
            current(&self.profile, &self.executable)?.0 == recovered
                && final_marker == recovered_marker
                && final_descriptor == recovered_descriptor
                && !aos_package_manager::profile::deployment::has_pending_deployment(
                    &self.profile.path,
                )?
                && completed_inspection.pending.is_none()
                && completed_inspection
                    .records
                    .iter()
                    .filter(|record| record.event == "begin")
                    .count()
                    == begin_count
                && self.read_state_file("value").await? == "interrupted"
                && self.read_state_file("count").await? == count_after_interruption,
            "boot retry changed authority, repeated dispatch, or started an extra reconciliation"
        );
        Ok(())
    }

    async fn verify_absent_package_acquisition(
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

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires the retained source-built boot-metadata fixture and isolated Nix store"]
async fn checked_metadata_adoption_recovers_and_preserves_operator_sources() -> Result<()> {
    exercise_adoption(false).await
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires actual source-built fixtures and an authenticated acquisition release"]
async fn host_selected_absent_package_acquires_module_and_commits_one_generation() -> Result<()> {
    exercise_adoption(true).await
}

async fn exercise_adoption(acquire_absent_package: bool) -> Result<()> {
    let harness = AdoptionHarness::open().await?;
    let (_, initial) = harness.verify_initial_metadata_adoption().await?;
    harness
        .verify_operator_switch_and_drift_repair(&initial)
        .await?;
    let (recovered, recovered_input) = harness
        .verify_interrupted_activation_recovery(&initial)
        .await?;
    harness
        .verify_interrupted_reconciliation_recovery(recovered)
        .await?;
    if acquire_absent_package {
        harness
            .verify_absent_package_acquisition(&initial, recovered, &recovered_input)
            .await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires the source-built dynamic preparation fixture and a private source store"]
async fn committed_dynamic_receipts_cross_stores_with_exact_authority() -> Result<()> {
    #[derive(Deserialize)]
    struct DynamicFixture {
        #[serde(flatten)]
        fixture: Fixture,
        #[serde(rename = "sourceAuthorization")]
        authorization: PathBuf,
        #[serde(rename = "sourcePlan")]
        plan: PathBuf,
    }

    let path = std::env::var_os("AOS_BOOT_HANDOFF_FIXTURE")
        .context("dynamic preparation fixture is required")?;
    let fixture: DynamicFixture = serde_json::from_slice(&tokio::fs::read(path).await?)?;
    let executable =
        PathBuf::from(std::env::var_os("AOS_NIX_STORE").context("source-built store is required")?);
    ensure!(
        std::env::var("AOS_NIX_EVAL_STORE")?.starts_with("local?root="),
        "dynamic handoff requires a private selected source store"
    );
    let cancellation = CancellationToken::default();
    let scratch = tempfile::tempdir()?;
    let target = scratch.path().join("target");
    tokio::fs::create_dir(&target).await?;
    let initrd = command(
        &fixture.fixture.initrd,
        &scratch.path().join("initrd"),
        None,
        &executable,
    )?;

    ensure!(
        super::handoff::handoff_in(&initrd, &fixture.fixture.binding, &target, &cancellation)
            .is_err()
            && tokio::fs::read_dir(&target)
                .await?
                .next_entry()
                .await?
                .is_none(),
        "uncommitted preparation mutated the target store"
    );
    aos_package_manager::native_deployment::apply(&initrd, &cancellation)?;
    let committed = reader::read_committed_preparation(&initrd, &fixture.fixture.binding)?;
    let roots = [
        committed.result.authorized_input.clone(),
        committed.result.committed_plan.clone(),
    ];
    ensure!(
        roots[0] != fixture.authorization && roots[1] != fixture.plan,
        "preparation reused prebuilt roots instead of creating dynamic receipts"
    );
    let mut source_bytes = Vec::new();
    for (root, original) in roots.iter().zip([&fixture.authorization, &fixture.plan]) {
        let bytes = reader::read_immutable_bounded(root, &executable, 2 * 1024 * 1024)?;
        ensure!(
            bytes == reader::read_immutable_bounded(original, &executable, 2 * 1024 * 1024)?
                && !tokio::fs::try_exists(target.join(root.strip_prefix("/")?)).await?,
            "dynamic receipt bytes changed or were already present in the target"
        );
        let mut dump = aos_nix::identity::store_nar_command(
            &executable,
            root.to_str().context("receipt UTF-8")?,
        )?;
        let nar = dump.output()?;
        ensure!(nar.status.success(), "source receipt NAR read failed");
        source_bytes.push((bytes, nar.stdout));
    }
    drop(committed);

    let mut unrelated: serde_json::Value =
        serde_json::from_slice(&tokio::fs::read(&fixture.fixture.binding).await?)?;
    unrelated["effect"] = serde_json::Value::String("0".repeat(64));
    let unrelated_binding = scratch.path().join("unrelated-binding.json");
    tokio::fs::write(&unrelated_binding, serde_json::to_vec(&unrelated)?).await?;
    ensure!(
        super::handoff::handoff_in(&initrd, &unrelated_binding, &target, &cancellation).is_err()
            && tokio::fs::read_dir(&target)
                .await?
                .next_entry()
                .await?
                .is_none(),
        "unrelated image binding mutated the target store"
    );

    let target_uri = format!("local?root={}", target.display());
    let target_command = |arguments: &[&str]| -> Result<std::process::Output> {
        Ok(std::process::Command::new(&executable)
            .args(["--store", &target_uri, "--option", "build-users-group", ""])
            .args(arguments)
            .output()?)
    };
    ensure!(
        target_command(&["--init"])?.status.success(),
        "target initialization failed"
    );
    for root in &roots {
        ensure!(
            !target_command(&["--check-validity", root.to_str().context("receipt UTF-8")?])?
                .status
                .success(),
            "dynamic receipt was registered before handoff"
        );
    }

    super::handoff::handoff_in(&initrd, &fixture.fixture.binding, &target, &cancellation)?;
    let journal_before =
        tokio::fs::read(initrd.state_directory.join("generations.journal")).await?;
    super::handoff::handoff_in(&initrd, &fixture.fixture.binding, &target, &cancellation)?;
    ensure!(
        tokio::fs::read(initrd.state_directory.join("generations.journal")).await?
            == journal_before,
        "receipt retry changed the authoritative journal"
    );
    ensure!(
        target_command(&["--gc"])?.status.success(),
        "target GC failed"
    );
    let modern = aos_nix::identity::store_command(&executable)?;
    for (root, (bytes, nar)) in roots.iter().zip(source_bytes) {
        let root_text = root.to_str().context("receipt UTF-8")?;
        let references = target_command(&["--query", "--references", root_text])?;
        let target_nar = std::process::Command::new(modern.get_program())
            .args([
                "--store",
                &target_uri,
                "--extra-experimental-features",
                "nix-command",
                "store",
                "dump-path",
                root_text,
            ])
            .output()?;
        ensure!(
            target_command(&["--check-validity", root_text])?
                .status
                .success()
                && references.status.success()
                && references.stdout.iter().all(u8::is_ascii_whitespace)
                && tokio::fs::read(target.join(root.strip_prefix("/")?)).await? == bytes
                && target_nar.status.success()
                && target_nar.stdout == nar,
            "handoff lost a retained receipt's registration, flat identity or bytes"
        );
    }
    for original in [&fixture.authorization, &fixture.plan] {
        ensure!(
            !target_command(&[
                "--check-validity",
                original.to_str().context("source UTF-8")?
            ])?
            .status
            .success(),
            "handoff imported an unselected source root"
        );
    }
    Ok(())
}
