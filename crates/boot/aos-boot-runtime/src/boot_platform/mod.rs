//! Systemd and ESP implementations of provider-neutral image rollout platform effects.
//!
//! - `storage` retains and releases staged/installed boot payloads across rollout leases.
//! - `selection` resolves entries, detects boot-count exhaustion, and parses EFI variables.
//! - `promotion` publishes staged candidate and recovery payloads onto the ESP.
//! - `health` executes the immutable boot-artifact contract health probe.
//! - `restart` requests and observes host restarts via `systemctl`.
//! - `success` blesses running boots and publishes stable defaults.

mod health;
mod promotion;
mod restart;
mod selection;
mod storage;
mod success;

#[cfg(test)]
mod tests;

use std::ffi::OsString;
use std::fs;
use std::io::Read as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail, ensure};
use aos_core::Sha256Digest;
use serde::{Deserialize, Serialize};

use crate::boot_storage::with_writable_boot;
use crate::image_profile::{BOOT_ROOT, IMAGE_PROFILE, PayloadSource};
use crate::recovery::RecoveryEntry;

use health::{contract_health_executable, health_observation};
use promotion::{checked_staged_bytes, promote_candidate};
use selection::{
    exhausted_candidate_boot, resolve_candidate_entry, running_entry, selected_entry,
    selection_observation, validate_clean_running_boot,
};
use storage::{
    physical_release_observed, release_payloads, retain_payloads, storage_observation,
};

const RETENTION_ROOT: &str = "rollout-retention";
const BOOT_ARTIFACT_CONTRACT: &str = "contract.json";
const MAX_BOOT_ARTIFACT_CONTRACT_BYTES: u64 = 64 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum BootPlatformRole {
    ArtifactStorage,
    Selection,
    Success,
    HealthObservation,
    HostRestart,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct ImageIdentity {
    toplevel: String,
    boot_artifact_contract: String,
    executor: String,
    state_format: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct RolloutRequest {
    predecessor: ImageIdentity,
    candidate: ImageIdentity,
    retention_expires_at_millis: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct BootArtifactContract {
    schema: String,
    health_executable: Option<PathBuf>,
    #[serde(default)]
    health_arguments: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SelectionRequest {
    rollout: RolloutRequest,
    entry: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ImageState {
    generations: Vec<ImageGeneration>,
    running: u32,
    #[serde(default)]
    pending: Option<u32>,
    #[serde(default)]
    active_rollout: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct ImageGeneration {
    number: u32,
    toplevel: String,
    native_executor_ref: String,
    state_version: String,
    boot_artifact_contract: String,
    boot_provider_state: ProviderStateEnvelope,
}

#[derive(Debug, Deserialize)]
struct ProviderStateEnvelope {
    schema: String,
    /// Stored under the historical `evidence` key of `boot_provider_state`.
    evidence: InstalledBootEntry,
}

/// Records the installed boot entry and staged UKI of one generation.
///
/// Promotion, retirement, and cleanup act on these recorded paths.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct InstalledBootEntry {
    installed_entry: String,
    #[serde(default, rename = "uki-source-path")]
    uki_source_path: Option<String>,
    #[serde(default)]
    uki_sha256: Option<String>,
    #[serde(default)]
    uki_byte_size: Option<u64>,
    #[serde(default)]
    retired: bool,
    #[serde(default, rename = "slot")]
    slot: Option<String>,
    #[serde(default, rename = "recovery")]
    recovery: Option<RecoveryEntry>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub(crate) struct BootPlatformTools {
    bootctl: PathBuf,
    bless_boot: PathBuf,
    mount: PathBuf,
    systemctl: PathBuf,
}

impl BootPlatformTools {
    pub(crate) fn from_launcher_arguments(arguments: &mut Vec<OsString>) -> Result<Option<Self>> {
        if arguments
            .get(1)
            .is_none_or(|argument| argument != "--bootctl")
        {
            return Ok(None);
        }
        ensure!(
            arguments.len() >= 9,
            "systemd launcher omitted its exact boot tool paths"
        );
        for (index, expected) in ["--bootctl", "--bless-boot", "--mount", "--systemctl"]
            .into_iter()
            .enumerate()
        {
            ensure!(
                arguments
                    .get(1 + index * 2)
                    .is_some_and(|value| value == expected),
                "systemd launcher tool arguments are not canonical"
            );
        }
        let tools = Self {
            bootctl: PathBuf::from(&arguments[2]),
            bless_boot: PathBuf::from(&arguments[4]),
            mount: PathBuf::from(&arguments[6]),
            systemctl: PathBuf::from(&arguments[8]),
        };
        tools.validate()?;
        arguments.drain(1..9);
        Ok(Some(tools))
    }

    fn validate(&self) -> Result<()> {
        validate_store_executable(&self.bootctl, "bootctl")?;
        validate_store_executable(&self.bless_boot, "systemd-bless-boot")?;
        validate_store_executable(&self.mount, "mount")?;
        validate_store_executable(&self.systemctl, "systemctl")?;
        Ok(())
    }
}

#[derive(Debug, Serialize)]
struct SuccessObservation<'a> {
    schema: &'a str,
    state: &'static str,
    entry: Option<String>,
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct RetentionManifest {
    schema: String,
    candidate: String,
    candidate_entry: String,
    candidate_sha256: Sha256Digest,
    predecessor: String,
    predecessor_entry: String,
    predecessor_sha256: Sha256Digest,
}

/// Executes one directly selected OS boot operation using retained tools.
///
/// # Errors
/// Returns an error for malformed bounded input, unretained tools, inconsistent
/// physical boot evidence, or a failed platform mutation.
pub(crate) fn run_from_process() -> Result<()> {
    let mut arguments = std::env::args_os().collect::<Vec<_>>();
    let tools = BootPlatformTools::from_launcher_arguments(&mut arguments)?
        .context("boot platform launcher omitted retained tools")?;
    ensure!(
        arguments.len() == 2,
        "boot platform requires exactly one operation"
    );
    let operation = arguments[1].to_str().context("operation is not UTF-8")?;
    let mut bytes = Vec::new();
    std::io::stdin()
        .take(64 * 1024 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= 64 * 1024,
        "boot platform input exceeds its bound"
    );
    let request: SelectionRequest = serde_json::from_slice(&bytes)?;
    validate_rollout(&request.rollout)?;
    let (role, method) = match operation {
        "retain" => (BootPlatformRole::ArtifactStorage, "retain"),
        "release" => (BootPlatformRole::ArtifactStorage, "release"),
        "observe-storage" => (BootPlatformRole::ArtifactStorage, "observe"),
        "select" => (BootPlatformRole::Selection, "select"),
        "observe-selection" => (BootPlatformRole::Selection, "observe"),
        "mark" => (BootPlatformRole::Success, "mark"),
        "observe-success" => (BootPlatformRole::Success, "observe"),
        "observe-release" => {
            let retired = physical_release_observed(&request.rollout)?;
            serde_json::to_writer(
                std::io::stdout().lock(),
                &serde_json::json!({"retired": retired}),
            )?;
            return Ok(());
        }
        "health" => (BootPlatformRole::HealthObservation, "observe"),
        "restart" => (BootPlatformRole::HostRestart, "request"),
        "validate-selection" => {
            installed_entry(&request.rollout.candidate)?;
            installed_entry(&request.rollout.predecessor)?;
            serde_json::to_writer(std::io::stdout().lock(), &serde_json::json!({"valid":true}))?;
            return Ok(());
        }
        "validate" => {
            let (root, contract) = boot_artifact_contract(&request.rollout.candidate)?;
            contract_health_executable(&root, &contract)?;
            installed_entry(&request.rollout.candidate)?;
            installed_entry(&request.rollout.predecessor)?;
            serde_json::to_writer(std::io::stdout().lock(), &serde_json::json!({"valid":true}))?;
            return Ok(());
        }
        "select-fallback" => {
            let entry = stable_entry(&installed_entry(&request.rollout.predecessor)?)?;
            with_writable_boot(&tools.mount, || {
                run(
                    &tools.bootctl,
                    &["set-preferred", &entry],
                    "selecting retained fallback",
                )
            })?;
            let result = selection_observation(
                "aos.systemd.boot-operation/v1",
                &request.rollout,
                Some(&entry),
            )?;
            serde_json::to_writer(std::io::stdout().lock(), &result)?;
            return Ok(());
        }
        "observe-boot-failure" => {
            let exhausted = exhausted_candidate_boot(&request.rollout)?;
            serde_json::to_writer(
                std::io::stdout().lock(),
                &serde_json::json!({"exhausted":exhausted}),
            )?;
            return Ok(());
        }
        "resolve" => {
            let entry = resolve_candidate_entry(&request.rollout)?;
            serde_json::to_writer(
                std::io::stdout().lock(),
                &serde_json::json!({"entry": entry}),
            )?;
            return Ok(());
        }
        _ => bail!("unsupported boot platform operation"),
    };
    let result = apply(
        role,
        "aos.systemd.boot-operation/v1",
        method,
        &request.rollout,
        request.entry.as_deref(),
        &tools,
    )?;
    serde_json::to_writer(std::io::stdout().lock(), &result)?;
    Ok(())
}

fn value<T: Serialize>(value: &T) -> Result<serde_json::Value> {
    serde_json::to_value(value).map_err(Into::into)
}


fn apply(
    role: BootPlatformRole,
    observation_schema: &str,
    method: &str,
    rollout: &RolloutRequest,
    entry: Option<&str>,
    tools: &BootPlatformTools,
) -> Result<serde_json::Value> {
    match (role, method) {
        (BootPlatformRole::ArtifactStorage, "retain") => {
            retain_payloads(rollout)?;
            storage_observation(observation_schema, rollout)
        }
        (BootPlatformRole::ArtifactStorage, "release") => {
            ensure!(
                now_millis()? >= rollout.retention_expires_at_millis,
                "boot payload retention lease has not expired"
            );
            with_writable_boot(&tools.mount, || release_payloads(rollout))?;
            storage_observation(observation_schema, rollout)
        }
        (BootPlatformRole::ArtifactStorage, "observe") => {
            storage_observation(observation_schema, rollout)
        }
        (BootPlatformRole::Selection, "resolve" | "observe") => {
            selection_observation(observation_schema, rollout, entry)
        }
        (BootPlatformRole::Selection, "select") => {
            let entry = entry.context("boot selection has no resolved entry")?;
            ensure!(
                entry == resolve_candidate_entry(rollout)?,
                "resolved boot entry changed before selection"
            );
            with_writable_boot(&tools.mount, || {
                promote_candidate(
                    &rollout.candidate,
                    selected_entry()?.as_deref() != Some(entry),
                )?;
                run(
                    &tools.bootctl,
                    &["set-oneshot", ""],
                    "clearing obsolete one-shot selection",
                )?;
                run(
                    &tools.bootctl,
                    &["set-preferred", entry],
                    "selecting the next boot entry",
                )
            })?;
            selection_observation(observation_schema, rollout, Some(entry))
        }
        (BootPlatformRole::Selection, "clear") => {
            let entry = entry.context("boot selection clear has no exact entry")?;
            let current = selected_entry()?;
            ensure!(
                current.as_deref() != Some(entry),
                "refusing to clear the active default without a replacement"
            );
            selection_observation(observation_schema, rollout, None)
        }
        (BootPlatformRole::Success, "mark") => {
            let stable = running_entry(rollout)?;
            let status = success::query_status(&tools.bless_boot, BOOT_ROOT)?;
            with_writable_boot(&tools.mount, || {
                success::mark(
                    status,
                    || validate_clean_running_boot(rollout, &stable),
                    || {
                        run(
                            &tools.bless_boot,
                            &["--path", BOOT_ROOT, "good"],
                            "marking the running boot successful",
                        )
                    },
                    || {
                        run(
                            &tools.bootctl,
                            &["set-default", &stable],
                            "publishing the stable boot default",
                        )
                    },
                )
            })?;
            success_observation(observation_schema, rollout)
        }
        (BootPlatformRole::Success, "observe") => success_observation(observation_schema, rollout),
        (BootPlatformRole::HealthObservation, "observe") => {
            health_observation(observation_schema, rollout)
        }
        (BootPlatformRole::HostRestart, "request") => {
            restart::request_restart(observation_schema, tools)
        }
        (BootPlatformRole::HostRestart, "observe") => restart::observe_restart(observation_schema),
        _ => bail!("unsupported boot platform method"),
    }
}


fn success_observation(
    observation_schema: &str,
    rollout: &RolloutRequest,
) -> Result<serde_json::Value> {
    let running = running_entry(rollout)?;
    let selected = selected_entry()?;
    value(&SuccessObservation {
        schema: observation_schema,
        state: if selected.as_deref() == Some(running.as_str()) {
            "marked"
        } else {
            "unmarked"
        },
        entry: Some(running),
    })
}


fn immutable_store_root(path: &Path, label: &str) -> Result<PathBuf> {
    ensure!(
        path.is_absolute()
            && path.starts_with("/nix/store")
            && path
                .components()
                .all(|component| matches!(component, Component::RootDir | Component::Normal(_))),
        "{label} is not a normalized immutable store path"
    );
    ensure!(
        path.strip_prefix("/nix/store")?.components().count() == 1,
        "{label} does not name an immutable artifact root"
    );
    let canonical = fs::canonicalize(path).with_context(|| format!("resolving {label}"))?;
    ensure!(
        canonical == path,
        "{label} is not its canonical artifact root"
    );
    Ok(canonical)
}

fn boot_artifact_contract(identity: &ImageIdentity) -> Result<(PathBuf, BootArtifactContract)> {
    let root = immutable_store_root(
        Path::new(&identity.boot_artifact_contract),
        "boot artifact contract",
    )?;
    let path = root.join(BOOT_ARTIFACT_CONTRACT);
    let metadata =
        fs::symlink_metadata(&path).with_context(|| format!("inspecting {}", path.display()))?;
    ensure!(
        metadata.file_type().is_file(),
        "boot artifact contract document is not a regular file"
    );
    ensure!(
        metadata.len() <= MAX_BOOT_ARTIFACT_CONTRACT_BYTES,
        "boot artifact contract document exceeds its size bound"
    );
    let contract: BootArtifactContract = serde_json::from_slice(
        &fs::read(&path).with_context(|| format!("reading {}", path.display()))?,
    )
    .with_context(|| format!("decoding {}", path.display()))?;
    ensure!(
        contract.schema == "aos.systemd.boot-artifact-contract/v1",
        "unsupported systemd boot artifact contract"
    );
    Ok((root, contract))
}


fn validate_rollout(request: &RolloutRequest) -> Result<()> {
    ensure!(
        !request.candidate.state_format.is_empty()
            && request.candidate.state_format == request.predecessor.state_format,
        "rollout images have incompatible state formats"
    );
    Ok(())
}

fn image_state() -> Result<ImageState> {
    let path = Path::new(IMAGE_PROFILE).join("state.json");
    serde_json::from_slice(&fs::read(&path).with_context(|| format!("reading {}", path.display()))?)
        .context("decoding image generation state")
}

fn generation_for<'a>(
    state: &'a ImageState,
    identity: &ImageIdentity,
) -> Result<&'a ImageGeneration> {
    let matches = state
        .generations
        .iter()
        .filter(|generation| {
            generation.boot_artifact_contract == identity.boot_artifact_contract
                && generation.toplevel == identity.toplevel
                && generation.native_executor_ref == identity.executor
                && generation.state_version == identity.state_format
        })
        .collect::<Vec<_>>();
    let [generation] = matches.as_slice() else {
        bail!("rollout image has no unique physical boot entry");
    };
    Ok(generation)
}

fn installed_entry(identity: &ImageIdentity) -> Result<String> {
    let state = image_state()?;
    let generation = generation_for(&state, identity)?;
    ensure!(
        generation.boot_provider_state.schema == "aos.systemd.boot-generation-state/v1",
        "unsupported selected boot generation state"
    );
    let evidence = &generation.boot_provider_state.evidence;
    ensure!(!evidence.retired, "boot generation is physically retired");
    let recorded = safe_entry_path(&evidence.installed_entry)?;
    if let Some(source) = &evidence.uki_source_path {
        let source = PayloadSource::parse(source)?;
        if matches!(source, PayloadSource::Staged(_)) {
            checked_staged_bytes(
                evidence,
                &source.resolve(Path::new(BOOT_ROOT), Path::new(IMAGE_PROFILE)),
            )?;
            return recorded
                .file_name()
                .and_then(|name| name.to_str())
                .map(ToOwned::to_owned)
                .context("invalid intended entry");
        }
    }
    let exact = Path::new(BOOT_ROOT).join(&recorded);
    if exact.is_file() {
        return recorded
            .file_name()
            .and_then(|name| name.to_str())
            .map(ToOwned::to_owned)
            .context("installed boot entry name is not UTF-8");
    }

    let filename = recorded
        .file_name()
        .and_then(|name| name.to_str())
        .context("boot entry has no UTF-8 filename")?;
    let stable = stable_entry(filename)?;
    let stable_stem = stable
        .strip_suffix(".efi")
        .context("stable boot entry has no suffix")?;
    let mut matches = fs::read_dir(Path::new(BOOT_ROOT).join("EFI/Linux"))?
        .filter_map(|entry| entry.ok())
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| {
            name == &stable
                || (name.starts_with(&format!("{stable_stem}+")) && name.ends_with(".efi"))
        })
        .collect::<Vec<_>>();
    ensure!(
        matches.len() == 1,
        "installed boot entry is missing or ambiguous"
    );
    Ok(matches.remove(0))
}


fn safe_entry_path(value: &str) -> Result<PathBuf> {
    let path = Path::new(value);
    let components = path.components().collect::<Vec<_>>();
    let [
        Component::Normal(efi),
        Component::Normal(linux),
        Component::Normal(file),
    ] = components.as_slice()
    else {
        bail!("boot entry path is outside EFI/Linux");
    };
    ensure!(
        *efi == "EFI" && *linux == "Linux",
        "boot entry path is outside EFI/Linux"
    );
    ensure!(
        file.to_str().is_some_and(|name| name.ends_with(".efi")),
        "boot entry filename is invalid"
    );
    Ok(path.to_path_buf())
}

fn stable_entry(entry: &str) -> Result<String> {
    ensure!(
        matches!(
            Path::new(entry).components().collect::<Vec<_>>().as_slice(),
            [Component::Normal(_)]
        ),
        "boot entry name is not a single path component"
    );
    let stem = entry
        .strip_suffix(".efi")
        .context("boot entry has no .efi suffix")?;
    let stable = match stem.rsplit_once('+') {
        Some((base, tries))
            if !base.is_empty()
                && !tries.is_empty()
                && tries.split('-').count() <= 2
                && tries.split('-').all(|part| {
                    !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit())
                }) =>
        {
            base
        }
        Some(_) => bail!("boot entry has an invalid terminal boot count"),
        None => stem,
    };
    Ok(format!("{stable}.efi"))
}


fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    aos_fs::write_atomic(path, bytes, aos_fs::AtomicWriteOptions::new().mode(0o600))
        .with_context(|| format!("atomically writing boot platform file {}", path.display()))
}


fn now_millis() -> Result<u64> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock precedes the Unix epoch")?;
    u64::try_from(elapsed.as_millis()).context("system time exceeds the rollout clock range")
}

fn sync_parent(path: &Path) -> Result<()> {
    aos_fs::sync_parent(path)
        .with_context(|| format!("syncing parent directory of {}", path.display()))
}


fn run(executable: &Path, arguments: &[&str], action: &str) -> Result<()> {
    let status = Command::new(executable)
        .env_clear()
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::inherit())
        .args(arguments)
        .status()
        .with_context(|| action.to_string())?;
    ensure!(status.success(), "{action} failed with {status}");
    Ok(())
}


fn validate_store_executable(path: &Path, label: &str) -> Result<PathBuf> {
    ensure!(path.is_absolute(), "{label} path is not absolute");
    ensure!(
        path.components()
            .all(|component| matches!(component, Component::RootDir | Component::Normal(_))),
        "{label} path is not normalized"
    );

    let store = Path::new("/nix/store");
    let relative = path
        .strip_prefix(store)
        .with_context(|| format!("{label} is outside the immutable store"))?;
    let package = relative
        .components()
        .next()
        .and_then(|component| match component {
            Component::Normal(package) => Some(package),
            _ => None,
        })
        .with_context(|| format!("{label} store path has no package identity"))?;
    ensure!(
        relative.components().count() > 1,
        "{label} does not name a file inside its package"
    );

    let package_root = fs::canonicalize(store.join(package))
        .with_context(|| format!("resolving {label} package root"))?;
    let executable = fs::canonicalize(path).with_context(|| format!("resolving {label}"))?;
    ensure!(
        executable.starts_with(package_root),
        "{label} escapes its selected package"
    );
    let metadata = fs::metadata(&executable).with_context(|| format!("inspecting {label}"))?;
    ensure!(metadata.is_file(), "{label} is not a regular file");
    ensure!(
        metadata.permissions().mode() & 0o111 != 0,
        "{label} is not executable"
    );

    Ok(executable)
}
