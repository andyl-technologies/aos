//! Confined Nix evaluation and fixed-output artifact hash materialization.

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};

use anyhow::{Context as _, Result, bail};
use aos_cli_ui::output::Printer;
use aos_package_maintenance::identity::ArtifactSlotId;
use aos_package_maintenance::plan::{ArtifactIntent, PackageUpdateUnitPlan, SemanticMutation};
use aos_package_maintenance::run::MaterializedArtifact;

use super::super::confinement::{ConfinementBackend, ConfinementProfile, wait_with_timeout};
use super::super::inventory;
use super::{apply_mutations, mutation_owner};

const MAX_MATERIALIZER_LOG_BYTES: usize = 8 * 1024 * 1024;
pub(super) const FAKE_HASH: &str = "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

pub(super) fn resolve_artifacts(
    root: &Path,
    scratch: &Path,
    backend: &dyn ConfinementBackend,
    unit: &PackageUpdateUnitPlan,
    verbose: u8,
    quiet: bool,
    printer: &Printer,
) -> Result<Vec<MaterializedArtifact>> {
    let mut output = Vec::with_capacity(unit.artifacts.len());
    for intent in &unit.artifacts {
        let activity = printer.activity(&format!(
            "Materialize artifact: {}/{}",
            unit.unit_id, intent.slot
        ));
        if !intent.outputs.is_empty() {
            bail!(
                "artifact {} declares repository outputs unsupported by this controller",
                intent.slot
            );
        }
        apply_artifact_hash(root, unit, intent, &intent.expected_hash, FAKE_HASH)?;
        let derivation = evaluated_artifact_derivation(
            root,
            scratch,
            backend,
            unit,
            &intent.slot,
            verbose,
            quiet,
        )?;
        if derivation == intent.expected_derivation {
            bail!(
                "artifact {} did not bind the updated source graph",
                intent.slot
            );
        }
        let hash = realize_artifact(root, scratch, backend, &derivation)?;
        apply_artifact_hash(root, unit, intent, FAKE_HASH, &hash)?;
        output.push(MaterializedArtifact {
            unit_id: unit.unit_id.clone(),
            slot: intent.slot.clone(),
            derivation,
            expected_hash: intent.expected_hash.clone(),
            hash,
        });
        activity.finish();
    }
    Ok(output)
}

fn apply_artifact_hash(
    root: &Path,
    unit: &PackageUpdateUnitPlan,
    intent: &ArtifactIntent,
    expected: &str,
    replacement: &str,
) -> Result<()> {
    apply_mutations(
        root,
        unit.unit_id.as_str(),
        &[SemanticMutation {
            owner: mutation_owner(unit)?.to_string(),
            field_path: vec![
                "artifacts".to_string(),
                intent.slot.to_string(),
                "hash".to_string(),
            ],
            expected: expected.to_string(),
            replacement: replacement.to_string(),
        }],
    )
}

fn evaluated_artifact_derivation(
    root: &Path,
    scratch: &Path,
    backend: &dyn ConfinementBackend,
    unit_plan: &PackageUpdateUnitPlan,
    slot: &ArtifactSlotId,
    verbose: u8,
    quiet: bool,
) -> Result<String> {
    let envelope = confined_inventory(root, scratch, backend, verbose, quiet)?;
    let unit = envelope
        .inventory
        .units
        .iter()
        .find(|unit| unit.unit_id == unit_plan.unit_id)
        .ok_or_else(|| anyhow::anyhow!("updated unit disappeared from inventory"))?;
    let member = unit
        .members
        .first()
        .ok_or_else(|| anyhow::anyhow!("updated unit has no package member"))?;
    instantiate_member(root, scratch, backend, member.as_str())?;
    unit.artifacts
        .get(slot)
        .map(|artifact| artifact.derivation.clone())
        .ok_or_else(|| anyhow::anyhow!("updated artifact {slot} disappeared from inventory"))
}

fn instantiate_member(
    root: &Path,
    scratch: &Path,
    backend: &dyn ConfinementBackend,
    member: &str,
) -> Result<()> {
    let executable = resolve_executable("nix-instantiate")?;
    let arguments = [
        root.join("default.nix").into_os_string(),
        "-A".into(),
        format!("pkgs.{member}").into(),
    ];
    let (mut command, _) = backend.command(
        &executable,
        &arguments,
        &[root.to_path_buf()],
        &[scratch.to_path_buf()],
        true,
        ConfinementProfile::Gates,
    )?;
    configure_nix_command(&mut command, root, scratch)?;
    let (status, _stdout, stderr, truncated) = bounded_output(command)?;
    if truncated || !status.success() {
        let detail = String::from_utf8_lossy(&stderr);
        bail!(
            "Nix could not instantiate artifact owner {member}: {}",
            detail.trim()
        );
    }
    Ok(())
}

fn realize_artifact(
    root: &Path,
    scratch: &Path,
    backend: &dyn ConfinementBackend,
    derivation: &str,
) -> Result<String> {
    let executable = resolve_executable("nix-store")?;
    let arguments = [OsString::from("--realise"), OsString::from(derivation)];
    let (mut command, _) = backend.command(
        &executable,
        &arguments,
        &[root.to_path_buf()],
        &[scratch.to_path_buf()],
        true,
        ConfinementProfile::Gates,
    )?;
    configure_nix_command(&mut command, root, scratch)?;
    let (status, _stdout, stderr, truncated) = bounded_output(command)?;
    if truncated {
        bail!("artifact materializer diagnostics exceeded the bounded log limit");
    }
    if status.success() {
        bail!("artifact materializer unexpectedly accepted the controller fake hash");
    }
    parse_hash_mismatch(&stderr)
}

pub(in super::super) fn parse_hash_mismatch(stderr: &[u8]) -> Result<String> {
    let text = std::str::from_utf8(stderr)
        .context("artifact materializer emitted non-UTF-8 diagnostics")?;
    let hashes = text
        .lines()
        .filter_map(|line| line.trim().strip_prefix("got:"))
        .map(str::trim)
        .filter(|value| value.starts_with("sha256-") && value.len() <= 128)
        .collect::<BTreeSet<_>>();
    if hashes.len() != 1 {
        bail!(
            "artifact materializer failed without one unambiguous SRI SHA-256 mismatch: {}",
            diagnostic_tail(stderr)
        );
    }
    hashes
        .first()
        .map(|value| (*value).to_string())
        .ok_or_else(|| anyhow::anyhow!("artifact materializer hash disappeared"))
}

pub(super) fn confined_inventory(
    root: &Path,
    scratch: &Path,
    backend: &dyn ConfinementBackend,
    _verbose: u8,
    _quiet: bool,
) -> Result<aos_package_maintenance::envelope::InventoryEnvelopeV1> {
    let default_nix = root.join("default.nix");
    let (inventory_value, inventory_confinement) = confined_nix_json(
        root,
        scratch,
        backend,
        [
            OsString::from("--extra-experimental-features"),
            OsString::from("nix-command"),
            OsString::from("eval"),
            OsString::from("--impure"),
            OsString::from("--json"),
            OsString::from("--file"),
            default_nix.into_os_string(),
            OsString::from("maintenanceInventory"),
        ],
    )?;
    let (target_value, target_confinement) = confined_nix_json(
        root,
        scratch,
        backend,
        [
            "--extra-experimental-features",
            "nix-command",
            "eval",
            "--impure",
            "--json",
            "--expr",
            "builtins.currentSystem",
        ],
    )?;
    if inventory_confinement != target_confinement {
        bail!("candidate inventory evaluations used different confinement policies");
    }
    let target = target_value
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| anyhow::anyhow!("builtins.currentSystem did not evaluate to text"))?;
    inventory::bind_evaluated(root, inventory_value, target)
}

pub(super) fn confined_nix_json(
    root: &Path,
    scratch: &Path,
    backend: &dyn ConfinementBackend,
    arguments: impl IntoIterator<Item = impl AsRef<OsStr>>,
) -> Result<(
    serde_json::Value,
    aos_package_maintenance::run::ConfinementEvidence,
)> {
    let executable = resolve_executable("nix")?;
    let arguments: Vec<OsString> = arguments
        .into_iter()
        .map(|arg| arg.as_ref().to_os_string())
        .collect();
    let (mut command, confinement) = backend.command(
        &executable,
        &arguments,
        &[root.to_path_buf()],
        &[scratch.to_path_buf()],
        true,
        ConfinementProfile::Gates,
    )?;
    configure_nix_command(&mut command, root, scratch)?;
    let (status, stdout, stderr, truncated) = bounded_output(command)?;
    if truncated || !status.success() {
        bail!(
            "confined Nix evaluation failed: {}",
            diagnostic_tail(&stderr)
        );
    }
    let value = serde_json::from_slice(&stdout).context("decoding confined Nix JSON output")?;
    Ok((value, confinement))
}

fn configure_nix_command(command: &mut Command, root: &Path, scratch: &Path) -> Result<()> {
    let home = scratch.join("home");
    let temporary = scratch.join("tmp");
    let cache = scratch.join("cache");
    for path in [&home, &temporary, &cache] {
        fs::create_dir_all(path)?;
    }
    command
        .current_dir(root)
        .env("HOME", home)
        .env("TMPDIR", temporary)
        .env("XDG_CACHE_HOME", cache)
        .env("NIX_REMOTE", "daemon")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for name in [
        "PATH",
        "USER",
        "LOGNAME",
        "LANG",
        "LC_ALL",
        "NIX_SSL_CERT_FILE",
        "SSL_CERT_FILE",
    ] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    Ok(())
}

pub(in super::super) fn resolve_executable(name: &str) -> Result<std::path::PathBuf> {
    let search = std::env::var_os("PATH").ok_or_else(|| anyhow::anyhow!("PATH is not set"))?;
    for directory in std::env::split_paths(&search) {
        let candidate = directory.join(name);
        if candidate.is_file() {
            let metadata = candidate
                .symlink_metadata()
                .with_context(|| format!("inspecting AOS {name}"))?;
            if metadata.file_type().is_symlink() {
                let target = candidate
                    .read_link()
                    .with_context(|| format!("resolving AOS {name} link"))?;
                let target = if target.is_absolute() {
                    target
                } else {
                    directory.join(target)
                };
                if target.starts_with("/nix/store") {
                    // Nix exposes legacy subcommands through multicall links.
                    // Preserve the selected link so argv[0] retains the
                    // `nix-instantiate` or `nix-store` command identity.
                    return Ok(candidate);
                }
            }
            return candidate
                .canonicalize()
                .with_context(|| format!("resolving AOS {name}"));
        }
    }
    bail!("AOS {name} is unavailable in PATH")
}

pub(super) fn diagnostic_tail(stderr: &[u8]) -> String {
    const LIMIT: usize = 2048;

    let start = stderr.len().saturating_sub(LIMIT);
    let mut output = String::from_utf8_lossy(&stderr[start..])
        .replace(['\r', '\n'], " ")
        .trim()
        .to_string();
    let mut remove = output.len().saturating_sub(LIMIT);
    while !output.is_char_boundary(remove) {
        remove += 1;
    }
    output.drain(..remove);
    output
}

fn bounded_output(
    mut command: Command,
) -> Result<(std::process::ExitStatus, Vec<u8>, Vec<u8>, bool)> {
    let mut child = command.spawn().context("spawning artifact materializer")?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow::anyhow!("artifact stdout was not captured"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| anyhow::anyhow!("artifact stderr was not captured"))?;
    let stdout_reader = std::thread::spawn(move || bounded_read(stdout));
    let stderr_reader = std::thread::spawn(move || bounded_read(stderr));
    let (status, timed_out) =
        wait_with_timeout(&mut child, ConfinementProfile::Gates.wall_seconds())?;
    let (stdout, stdout_truncated) = stdout_reader
        .join()
        .map_err(|_| anyhow::anyhow!("artifact stdout reader panicked"))??;
    let (stderr, stderr_truncated) = stderr_reader
        .join()
        .map_err(|_| anyhow::anyhow!("artifact stderr reader panicked"))??;
    if timed_out {
        bail!("artifact materializer exceeded its wall-time budget");
    }
    Ok((status, stdout, stderr, stdout_truncated || stderr_truncated))
}

fn bounded_read(mut reader: impl std::io::Read) -> Result<(Vec<u8>, bool)> {
    let mut retained = Vec::new();
    let mut buffer = [0_u8; 64 * 1024];
    let mut truncated = false;
    loop {
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        let remaining = MAX_MATERIALIZER_LOG_BYTES.saturating_sub(retained.len());
        let accepted = remaining.min(count);
        retained.extend_from_slice(&buffer[..accepted]);
        truncated |= accepted < count;
    }
    Ok((retained, truncated))
}
