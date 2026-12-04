//! Domain definitions for BPF-LSM and BPF network policy activation.

use std::fs;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context as _, Result, ensure};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::native::{path_text, resolve_artifact_path};

const NETWORK_LINK_NAMES: &[&str] = &["bind4", "bind6", "connect4", "connect6"];

/// Domain-specific policy contract parameterizing [`crate::BpfPolicyEngine`].
pub trait BpfDomain {
    /// Typed per-policy selection deserialized from invocation input.
    type Selection: Clone + DeserializeOwned + Serialize;
    /// Resolved per-policy selection carrying validated immutable paths.
    type Resolved: Clone + Serialize;

    /// Human-readable domain label used in error context.
    const LABEL: &'static str;
    /// Context schema identifier.
    const CONTEXT_SCHEMA: &'static str;
    /// Ownership marker schema identifier.
    const MARKER_SCHEMA: &'static str;
    /// Observation schema identifier.
    const OBSERVATION_SCHEMA: &'static str;
    /// Canonical resource digest domain for marker file naming.
    const RESOURCE_DOMAIN: &'static str;
    /// Default production bpffs pin root.
    const PIN_ROOT: &'static str;
    /// Default production state directory root.
    const STATE_ROOT: &'static str;
    /// Relative path to the package-owned loader executable.
    const LOADER_RELPATH: &'static str;

    /// Returns the canonical policy name for a selection.
    fn selection_name(selection: &Self::Selection) -> &str;

    /// Returns the canonical policy name for a resolved policy.
    fn resolved_name(resolved: &Self::Resolved) -> &str;

    /// Validates domain-specific selection fields and returns all pins it owns.
    ///
    /// # Errors
    ///
    /// Returns an error when domain-specific selection fields are invalid.
    fn validate_selection(selection: &Self::Selection) -> Result<Vec<String>>;

    /// Resolves immutable artifact paths and domain-specific paths for one selection.
    ///
    /// # Errors
    ///
    /// Returns an error when any referenced artifact escapes `immutable_root`
    /// or domain-specific paths fail validation.
    fn resolve_selection(
        selection: &Self::Selection,
        immutable_root: &Path,
    ) -> Result<Self::Resolved>;

    /// Returns all pin names expected for one resolved policy.
    fn policy_pins(resolved: &Self::Resolved) -> Vec<String>;

    /// Reports whether `pin` is a valid pin name for this domain.
    fn is_valid_pin_name(pin: &str) -> bool;

    /// Prepares any required per-policy pin directory and builds loader argv.
    ///
    /// # Errors
    ///
    /// Returns an error if pin directory creation or UTF-8 path conversion fails.
    fn prepare_loader_args(resolved: &Self::Resolved, pin_directory: &Path) -> Result<Vec<String>>;

    /// Removes any empty domain-owned pin subdirectories after unlinking pins.
    ///
    /// # Errors
    ///
    /// Returns an error on unexpected directory removal failure.
    fn cleanup_pin_directories(_pin_root: &Path, _pins: &[String]) -> Result<()> {
        Ok(())
    }
}

/// Validates a policy or program identifier component.
pub(crate) fn safe_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
}

/// One BPF-LSM policy selection from invocation input.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LsmPolicySelection {
    /// Policy identifier.
    pub name: String,
    /// Immutable policy JSON path in the store.
    pub policy: String,
    /// Immutable compiled BPF object path in the store.
    pub object: String,
    /// Sorted unique BPF program names within the policy.
    pub programs: Vec<String>,
}

/// Resolved BPF-LSM policy with validated immutable store paths.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ResolvedLsmPolicy {
    /// Policy identifier.
    pub name: String,
    /// Canonical policy JSON path.
    pub policy: PathBuf,
    /// Canonical BPF object path.
    pub object: PathBuf,
    /// Sorted unique BPF program names.
    pub programs: Vec<String>,
}

/// Domain implementation for package-selected BPF-LSM policies.
pub struct EbpfLsmDomain;

impl EbpfLsmDomain {
    pub(crate) fn pin_name(policy: &str, program: &str) -> String {
        format!("{policy}-{program}")
    }
}

impl BpfDomain for EbpfLsmDomain {
    type Selection = LsmPolicySelection;
    type Resolved = ResolvedLsmPolicy;

    const LABEL: &'static str = "BPF-LSM";
    const CONTEXT_SCHEMA: &'static str = "aos.linux.ebpf-lsm-policy-context/v1";
    const MARKER_SCHEMA: &'static str = "aos.linux.ebpf-lsm-policy-state/v1";
    const OBSERVATION_SCHEMA: &'static str = "aos.security.ebpf-lsm-observation/v1";
    const RESOURCE_DOMAIN: &'static str = "aos.linux.ebpf-lsm-policy-resource/v1";
    const PIN_ROOT: &'static str = "/sys/fs/bpf/aos/lsm";
    const STATE_ROOT: &'static str = "/run/aos/ebpf-lsm-policy";
    const LOADER_RELPATH: &'static str = "libexec/aos-ebpf-lsm-loader";

    fn selection_name(selection: &Self::Selection) -> &str {
        &selection.name
    }

    fn resolved_name(resolved: &Self::Resolved) -> &str {
        &resolved.name
    }

    fn validate_selection(selection: &Self::Selection) -> Result<Vec<String>> {
        ensure!(
            !selection.programs.is_empty() && selection.programs.len() <= 64,
            "BPF-LSM policy must select 1..=64 programs"
        );
        ensure!(
            selection.programs.windows(2).all(|pair| pair[0] < pair[1]),
            "BPF-LSM program names are not canonical and unique"
        );
        let mut pins = Vec::with_capacity(selection.programs.len());
        for program in &selection.programs {
            ensure!(safe_name(program), "invalid BPF-LSM program name");
            pins.push(Self::pin_name(&selection.name, program));
        }
        Ok(pins)
    }

    fn resolve_selection(
        selection: &Self::Selection,
        immutable_root: &Path,
    ) -> Result<Self::Resolved> {
        Ok(ResolvedLsmPolicy {
            name: selection.name.clone(),
            policy: resolve_artifact_path(&selection.policy, immutable_root)?,
            object: resolve_artifact_path(&selection.object, immutable_root)?,
            programs: selection.programs.clone(),
        })
    }

    fn policy_pins(resolved: &Self::Resolved) -> Vec<String> {
        resolved
            .programs
            .iter()
            .map(|program| Self::pin_name(&resolved.name, program))
            .collect()
    }

    fn is_valid_pin_name(pin: &str) -> bool {
        pin.len() <= 257 && safe_name(pin)
    }

    fn prepare_loader_args(resolved: &Self::Resolved, pin_directory: &Path) -> Result<Vec<String>> {
        Ok(vec![
            "load".into(),
            "--policy".into(),
            path_text(&resolved.policy, Self::LABEL)?.into(),
            "--object".into(),
            path_text(&resolved.object, Self::LABEL)?.into(),
            "--pin-dir".into(),
            path_text(pin_directory, Self::LABEL)?.into(),
        ])
    }
}

/// One BPF network policy selection from invocation input.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NetPolicySelection {
    /// Policy identifier.
    pub name: String,
    /// Unified cgroup v2 path beneath `/sys/fs/cgroup`.
    pub cgroup: String,
    /// Immutable policy JSON path in the store.
    pub policy: String,
    /// Immutable compiled BPF object path in the store.
    pub object: String,
}

/// Resolved BPF network policy with validated immutable store and cgroup paths.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ResolvedNetPolicy {
    /// Policy identifier.
    pub name: String,
    /// Checked cgroup v2 path.
    pub cgroup: PathBuf,
    /// Canonical policy JSON path.
    pub policy: PathBuf,
    /// Canonical BPF object path.
    pub object: PathBuf,
}

/// Domain implementation for package-selected BPF network policies.
pub struct EbpfNetPolicyDomain;

impl EbpfNetPolicyDomain {
    pub(crate) fn pin_name(policy: &str, link: &str) -> String {
        format!("{policy}/{link}")
    }
}

impl BpfDomain for EbpfNetPolicyDomain {
    type Selection = NetPolicySelection;
    type Resolved = ResolvedNetPolicy;

    const LABEL: &'static str = "BPF network";
    const CONTEXT_SCHEMA: &'static str = "aos.linux.ebpf-net-policy-context/v1";
    const MARKER_SCHEMA: &'static str = "aos.linux.ebpf-net-policy-state/v1";
    const OBSERVATION_SCHEMA: &'static str = "aos.security.ebpf-net-policy-observation/v1";
    const RESOURCE_DOMAIN: &'static str = "aos.linux.ebpf-net-policy-resource/v1";
    const PIN_ROOT: &'static str = "/sys/fs/bpf/aos/network";
    const STATE_ROOT: &'static str = "/run/aos/ebpf-net-policy";
    const LOADER_RELPATH: &'static str = "libexec/aos-ebpf-net-policy-loader";

    fn selection_name(selection: &Self::Selection) -> &str {
        &selection.name
    }

    fn resolved_name(resolved: &Self::Resolved) -> &str {
        &resolved.name
    }

    fn validate_selection(selection: &Self::Selection) -> Result<Vec<String>> {
        checked_cgroup_path(&selection.cgroup)?;
        Ok(NETWORK_LINK_NAMES
            .iter()
            .map(|link| Self::pin_name(&selection.name, link))
            .collect())
    }

    fn resolve_selection(
        selection: &Self::Selection,
        immutable_root: &Path,
    ) -> Result<Self::Resolved> {
        Ok(ResolvedNetPolicy {
            name: selection.name.clone(),
            cgroup: checked_cgroup_path(&selection.cgroup)?,
            policy: resolve_artifact_path(&selection.policy, immutable_root)?,
            object: resolve_artifact_path(&selection.object, immutable_root)?,
        })
    }

    fn policy_pins(resolved: &Self::Resolved) -> Vec<String> {
        NETWORK_LINK_NAMES
            .iter()
            .map(|link| Self::pin_name(&resolved.name, link))
            .collect()
    }

    fn is_valid_pin_name(pin: &str) -> bool {
        pin.len() <= 257
            && pin.split_once('/').is_some_and(|(policy, link)| {
                safe_name(policy) && NETWORK_LINK_NAMES.binary_search(&link).is_ok()
            })
    }

    fn prepare_loader_args(resolved: &Self::Resolved, pin_directory: &Path) -> Result<Vec<String>> {
        let policy_pin_directory = pin_directory.join(&resolved.name);
        fs::create_dir_all(&policy_pin_directory)?;
        Ok(vec![
            "apply".into(),
            "--policy".into(),
            path_text(&resolved.policy, Self::LABEL)?.into(),
            "--cgroup".into(),
            path_text(&resolved.cgroup, Self::LABEL)?.into(),
            "--object".into(),
            path_text(&resolved.object, Self::LABEL)?.into(),
            "--pin-dir".into(),
            path_text(&policy_pin_directory, Self::LABEL)?.into(),
        ])
    }

    fn cleanup_pin_directories(pin_root: &Path, pins: &[String]) -> Result<()> {
        for directory in pins
            .iter()
            .filter_map(|pin| pin.split_once('/').map(|pair| pair.0))
        {
            match fs::remove_dir(pin_root.join(directory)) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) if error.kind() == std::io::ErrorKind::DirectoryNotEmpty => {}
                Err(error) => {
                    return Err(error)
                        .with_context(|| format!("removing BPF pin directory {directory}"));
                }
            }
        }
        Ok(())
    }
}

fn checked_cgroup_path(value: &str) -> Result<PathBuf> {
    let path = Path::new(value);
    ensure!(
        path.is_absolute()
            && path.starts_with("/sys/fs/cgroup")
            && path
                .components()
                .all(|component| matches!(component, Component::RootDir | Component::Normal(_))),
        "BPF network cgroup path is outside the unified cgroup hierarchy"
    );
    Ok(path.to_path_buf())
}
