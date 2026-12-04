//! Shared BPF policy reconciliation engine parameterized by [`BpfDomain`].

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::marker::PhantomData;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use anyhow::{Context as _, Result, bail, ensure};
use aos_activation::activation::{Action, Invocation};
use aos_activation::provider::{NativeProvider, StateDirLock, validate_purpose_action};
use aos_core::Sha256Digest;
use rustix::fs::OFlags;
use serde::{Deserialize, Serialize};

use crate::domain::{BpfDomain, safe_name};
use crate::native::Executable;

const STORE_ROOT: &str = "/nix/store";
const MAX_MARKER_BYTES: u64 = 256 * 1024;
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct PolicySetRequest<S> {
    policies: Vec<S>,
}

#[derive(Clone, Debug, Serialize)]
struct ProviderContext<R> {
    schema: String,
    loader: Executable,
    pin_directory: PathBuf,
    policies: Vec<R>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct StateMarker {
    schema: String,
    revision: String,
    pins: Vec<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
enum PolicyState {
    Absent,
    Applied,
    Drifted,
    Unknown,
}

#[derive(Clone, Debug, Serialize)]
struct PolicyObservation<S> {
    schema: String,
    expected: PolicySetRequest<S>,
    state: PolicyState,
    loaded: Vec<String>,
}

/// Shared native activation engine for package-selected BPF policies.
pub struct BpfPolicyEngine<D: BpfDomain> {
    immutable_root: PathBuf,
    pin_root: PathBuf,
    state_root: PathBuf,
    _domain: PhantomData<fn() -> D>,
}

impl<D: BpfDomain> BpfPolicyEngine<D> {
    /// Constructs the production provider over the immutable store and bpffs.
    #[must_use]
    pub fn production() -> Self {
        Self {
            immutable_root: STORE_ROOT.into(),
            pin_root: D::PIN_ROOT.into(),
            state_root: D::STATE_ROOT.into(),
            _domain: PhantomData,
        }
    }

    #[cfg(test)]
    fn for_test(immutable_root: PathBuf, pin_root: PathBuf, state_root: PathBuf) -> Self {
        Self {
            immutable_root,
            pin_root,
            state_root,
            _domain: PhantomData,
        }
    }

    /// Executes or observes one native activation invocation.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid inputs, immutable artifacts, ownership
    /// conflicts, or failed loader execution.
    pub fn handle(&self, purpose: &str, input: &[u8]) -> Result<Vec<u8>> {
        let invocation: Invocation =
            aos_core::json::from_slice(input, &format!("{} invocation", D::LABEL))?;
        validate_purpose_action(purpose, invocation.action)?;
        let desired: PolicySetRequest<D::Selection> =
            serde_json::from_value(invocation.input.clone())?;
        validate_request::<D>(&desired)?;
        let context = self.resolve_context(&desired)?;
        let _lock = StateDirLock::acquire_exclusive(&self.state_root)?;

        let output = match purpose {
            "apply" => {
                self.apply(
                    &context,
                    &invocation.id,
                    invocation.revision.clone(),
                    invocation.effect.timeout_ms,
                )?;
                let observation =
                    self.observe(&desired, &context, &invocation.id, &invocation.revision)?;
                ensure!(
                    observation.state == PolicyState::Applied,
                    "policy pins did not converge"
                );
                serde_json::json!({"loaded": observation.loaded})
            }
            "remove" => {
                self.remove(&invocation.id)?;
                serde_json::json!({})
            }
            _ => {
                let observation =
                    self.observe(&desired, &context, &invocation.id, &invocation.revision)?;
                match (invocation.action, observation.state) {
                    (_, PolicyState::Absent) => serde_json::json!({"status": "absent"}),
                    (Action::Apply, PolicyState::Applied) => {
                        serde_json::json!({"status": "current", "outputs": {"loaded": observation.loaded}})
                    }
                    (_, PolicyState::Drifted) | (Action::Remove, PolicyState::Applied) => {
                        serde_json::json!({"status": "retry-safe"})
                    }
                    (_, PolicyState::Unknown) => serde_json::json!({"status": "indeterminate"}),
                }
            }
        };
        aos_core::json::canonical_json(&output)
    }

    fn resolve_context(
        &self,
        desired: &PolicySetRequest<D::Selection>,
    ) -> Result<ProviderContext<D::Resolved>> {
        let loader = Executable::from_process(&self.immutable_root, D::LOADER_RELPATH)?;
        let policies = desired
            .policies
            .iter()
            .map(|policy| D::resolve_selection(policy, &self.immutable_root))
            .collect::<Result<Vec<_>>>()?;
        Ok(ProviderContext {
            schema: D::CONTEXT_SCHEMA.into(),
            loader,
            pin_directory: self.pin_root.clone(),
            policies,
        })
    }

    fn observe(
        &self,
        desired: &PolicySetRequest<D::Selection>,
        context: &ProviderContext<D::Resolved>,
        target: &str,
        desired_revision: &str,
    ) -> Result<PolicyObservation<D::Selection>> {
        let marker = self.read_marker(target)?;
        let expected_pins = pin_names::<D>(&context.policies);
        let present = expected_pins
            .iter()
            .filter(|pin| context.pin_directory.join(pin).exists())
            .cloned()
            .collect::<BTreeSet<_>>();
        let expected = expected_pins.iter().cloned().collect::<BTreeSet<_>>();
        let owned = marker.as_ref().is_some_and(|marker| {
            marker.revision == desired_revision
                && marker.pins.iter().cloned().collect::<BTreeSet<_>>() == expected
        });
        let state = if marker.is_none() && present.is_empty() {
            PolicyState::Absent
        } else if marker.is_none() {
            PolicyState::Unknown
        } else if owned && present == expected {
            PolicyState::Applied
        } else {
            PolicyState::Drifted
        };
        let loaded = context
            .policies
            .iter()
            .filter(|policy| {
                D::policy_pins(policy)
                    .iter()
                    .all(|pin| present.contains(pin))
            })
            .map(|policy| D::resolved_name(policy).to_owned())
            .collect();
        Ok(PolicyObservation {
            schema: D::OBSERVATION_SCHEMA.into(),
            expected: desired.clone(),
            state,
            loaded,
        })
    }

    #[allow(clippy::disallowed_methods)]
    fn apply(
        &self,
        context: &ProviderContext<D::Resolved>,
        target: &str,
        revision: String,
        remaining_millis: u64,
    ) -> Result<()> {
        let marker = self.read_marker(target)?;
        let pins = pin_names::<D>(&context.policies);
        if marker.is_none()
            && pins
                .iter()
                .any(|pin| context.pin_directory.join(pin).exists())
        {
            bail!("refusing to replace unmanaged {} pins", D::LABEL);
        }
        if let Some(marker) = marker {
            remove_pins::<D>(&context.pin_directory, &marker.pins)?;
        }
        self.write_marker(
            target,
            &StateMarker {
                schema: D::MARKER_SCHEMA.into(),
                revision,
                pins,
            },
        )?;

        let started = Instant::now();
        for policy in &context.policies {
            let args = D::prepare_loader_args(policy, &context.pin_directory)?;
            let remaining = remaining_millis
                .saturating_sub(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX));
            let output = context
                .loader
                .run(&self.immutable_root, &args, remaining, D::LABEL)?;
            ensure!(
                output.status.success(),
                "{} loader rejected policy {}: {}",
                D::LABEL,
                D::resolved_name(policy),
                String::from_utf8_lossy(&output.stderr)
            );
        }
        Ok(())
    }

    fn remove(&self, target: &str) -> Result<()> {
        let Some(marker) = self.read_marker(target)? else {
            return Ok(());
        };
        remove_pins::<D>(&self.pin_root, &marker.pins)?;
        match fs::remove_file(self.marker_path(target)?) {
            Ok(()) => {
                File::open(&self.state_root)?.sync_all()?;
                Ok(())
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => {
                Err(error).with_context(|| format!("removing {} ownership marker", D::LABEL))
            }
        }
    }

    fn marker_path(&self, target: &str) -> Result<PathBuf> {
        let digest = Sha256Digest::of_canonical(D::RESOURCE_DOMAIN, &target)?;
        Ok(self
            .state_root
            .join(digest.to_string().trim_start_matches("sha256:")))
    }

    fn read_marker(&self, target: &str) -> Result<Option<StateMarker>> {
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(OFlags::NOFOLLOW.bits() as i32)
            .open(self.marker_path(target)?)
        {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("opening {} ownership marker", D::LABEL));
            }
        };
        ensure!(
            file.metadata()?.is_file(),
            "{} ownership marker is not a regular file",
            D::LABEL
        );
        let mut bytes = Vec::new();
        file.take(MAX_MARKER_BYTES + 1)
            .read_to_end(&mut bytes)
            .with_context(|| format!("reading bounded {} ownership marker", D::LABEL))?;
        ensure!(
            u64::try_from(bytes.len()).unwrap_or(u64::MAX) <= MAX_MARKER_BYTES,
            "{} ownership marker exceeds its document bound",
            D::LABEL
        );
        let marker: StateMarker =
            aos_core::json::from_slice(&bytes, &format!("{} ownership marker", D::LABEL))?;
        validate_marker::<D>(&marker)?;
        Ok(Some(marker))
    }

    fn write_marker(&self, target: &str, marker: &StateMarker) -> Result<()> {
        validate_marker::<D>(marker)?;
        fs::create_dir_all(&self.state_root)?;
        ensure!(
            !fs::symlink_metadata(&self.state_root)?
                .file_type()
                .is_symlink(),
            "{} state root is a symlink",
            D::LABEL
        );
        fs::set_permissions(&self.state_root, fs::Permissions::from_mode(0o700))?;
        let path = self.marker_path(target)?;
        let stem = path
            .file_name()
            .and_then(|name| name.to_str())
            .with_context(|| format!("{} marker path has no UTF-8 file name", D::LABEL))?;
        let bytes = aos_core::json::canonical_json(&serde_json::to_value(marker)?)?;
        let (temporary, mut file) = create_temporary(&self.state_root, stem, D::LABEL)?;
        let result = (|| -> Result<()> {
            file.write_all(&bytes)?;
            file.sync_all()?;
            fs::rename(&temporary, &path)?;
            File::open(&self.state_root)?.sync_all()?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result
    }
}

impl<D: BpfDomain> NativeProvider for BpfPolicyEngine<D> {
    fn handle(&self, purpose: &str, input: &[u8]) -> Result<Vec<u8>> {
        Self::handle(self, purpose, input)
    }
}

fn create_temporary(root: &Path, stem: &str, label: &str) -> Result<(PathBuf, File)> {
    for _ in 0..1024 {
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let temporary = root.join(format!(".{stem}.{}.{sequence}.tmp", std::process::id()));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(OFlags::NOFOLLOW.bits() as i32)
            .open(&temporary)
        {
            Ok(file) => return Ok((temporary, file)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(error).with_context(|| format!("creating {label} marker temporary"));
            }
        }
    }
    bail!("{label} marker temporary names exhausted")
}

fn validate_request<D: BpfDomain>(request: &PolicySetRequest<D::Selection>) -> Result<()> {
    ensure!(
        !request.policies.is_empty() && request.policies.len() <= 64,
        "{} policy set must contain 1..=64 policies",
        D::LABEL
    );
    let mut names = BTreeSet::new();
    let mut pins = BTreeSet::new();
    for policy in &request.policies {
        let name = D::selection_name(policy);
        ensure!(safe_name(name), "invalid {} policy name", D::LABEL);
        ensure!(names.insert(name), "duplicate {} policy name", D::LABEL);
        for pin in D::validate_selection(policy)? {
            ensure!(
                pins.insert(pin),
                "{} policies produce a duplicate pin",
                D::LABEL
            );
        }
    }
    ensure!(
        request
            .policies
            .windows(2)
            .all(|pair| D::selection_name(&pair[0]) < D::selection_name(&pair[1])),
        "{} policies are not in canonical name order",
        D::LABEL
    );
    Ok(())
}

fn validate_marker<D: BpfDomain>(marker: &StateMarker) -> Result<()> {
    ensure!(
        marker.schema == D::MARKER_SCHEMA,
        "unsupported marker schema"
    );
    ensure!(
        !marker.pins.is_empty() && marker.pins.len() <= 4096,
        "{} marker has an invalid pin set",
        D::LABEL
    );
    ensure!(
        marker.pins.windows(2).all(|pair| pair[0] < pair[1]),
        "{} marker pins are not canonical and unique",
        D::LABEL
    );
    ensure!(
        marker.pins.iter().all(|pin| D::is_valid_pin_name(pin)),
        "{} marker contains an invalid pin name",
        D::LABEL
    );
    Ok(())
}

fn pin_names<D: BpfDomain>(policies: &[D::Resolved]) -> Vec<String> {
    let mut pins = policies
        .iter()
        .flat_map(D::policy_pins)
        .collect::<Vec<_>>();
    pins.sort();
    pins
}

fn remove_pins<D: BpfDomain>(pin_root: &Path, pins: &[String]) -> Result<()> {
    for pin in pins {
        ensure!(
            D::is_valid_pin_name(pin),
            "refusing to remove an invalid BPF pin name"
        );
        match fs::remove_file(pin_root.join(pin)) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).with_context(|| format!("removing BPF pin {pin}")),
        }
    }
    D::cleanup_pin_directories(pin_root, pins)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{
        EbpfLsmDomain, EbpfNetPolicyDomain, LsmPolicySelection, NetPolicySelection,
    };
    use crate::native::resolve_artifact_path;
    use tempfile::tempdir;

    fn target() -> String {
        "test-host-policy".into()
    }

    fn lsm_policy(root: &Path) -> LsmPolicySelection {
        LsmPolicySelection {
            name: "audit".into(),
            policy: root
                .join("share/policy.json")
                .to_string_lossy()
                .into_owned(),
            object: root.join("lib/policy.bpf.o").to_string_lossy().into_owned(),
            programs: vec!["file_mprotect".into()],
        }
    }

    fn net_policy(root: &Path) -> NetPolicySelection {
        NetPolicySelection {
            name: "audit".into(),
            cgroup: "/sys/fs/cgroup/aos/audit".into(),
            policy: root
                .join("share/policy.json")
                .to_string_lossy()
                .into_owned(),
            object: root.join("lib/policy.bpf.o").to_string_lossy().into_owned(),
        }
    }

    #[test]
    fn lsm_selected_artifacts_and_owned_pins_are_exact() {
        let temporary = tempdir().expect("temporary directory");
        let immutable = temporary.path().join("store");
        let package = immutable.join("package");
        let pins = temporary.path().join("pins");
        let state = temporary.path().join("state");
        fs::create_dir_all(package.join("share")).expect("policy directory");
        fs::create_dir_all(package.join("lib")).expect("object directory");
        fs::create_dir_all(&pins).expect("pin directory");
        fs::write(package.join("share/policy.json"), b"{}").expect("policy");
        fs::write(package.join("lib/policy.bpf.o"), b"bpf").expect("object");
        let provider = BpfPolicyEngine::<EbpfLsmDomain>::for_test(immutable, pins.clone(), state);
        let resolved =
            EbpfLsmDomain::resolve_selection(&lsm_policy(&package), &provider.immutable_root)
                .expect("resolve policy");
        assert_eq!(resolved.policy, package.join("share/policy.json"));
        assert_eq!(resolved.object, package.join("lib/policy.bpf.o"));

        let owned = EbpfLsmDomain::pin_name("audit", "file_mprotect");
        fs::write(pins.join(&owned), b"pin").expect("owned pin");
        fs::write(pins.join("another-owner"), b"pin").expect("foreign pin");
        provider
            .write_marker(
                &target(),
                &StateMarker {
                    schema: EbpfLsmDomain::MARKER_SCHEMA.into(),
                    revision: "revision".into(),
                    pins: vec![owned.clone()],
                },
            )
            .expect("write marker");
        provider.remove(&target()).expect("remove resource");
        assert!(!pins.join(owned).exists());
        assert!(pins.join("another-owner").exists());
    }

    #[test]
    fn net_selected_artifacts_and_owned_pins_are_exact() {
        let temporary = tempdir().expect("temporary directory");
        let immutable = temporary.path().join("store");
        let package = immutable.join("package");
        let pins = temporary.path().join("pins");
        let state = temporary.path().join("state");
        fs::create_dir_all(package.join("share")).expect("policy directory");
        fs::create_dir_all(package.join("lib")).expect("object directory");
        fs::create_dir_all(&pins).expect("pin directory");
        fs::write(package.join("share/policy.json"), b"{}").expect("policy");
        fs::write(package.join("lib/policy.bpf.o"), b"bpf").expect("object");
        let provider =
            BpfPolicyEngine::<EbpfNetPolicyDomain>::for_test(immutable, pins.clone(), state);
        let resolved =
            EbpfNetPolicyDomain::resolve_selection(&net_policy(&package), &provider.immutable_root)
                .expect("resolve policy");
        assert_eq!(resolved.policy, package.join("share/policy.json"));
        assert_eq!(resolved.object, package.join("lib/policy.bpf.o"));

        fs::create_dir_all(pins.join("audit")).expect("owned pin directory");
        let owned = EbpfNetPolicyDomain::pin_name("audit", "bind4");
        fs::write(pins.join(&owned), b"pin").expect("owned pin");
        fs::write(pins.join("another-owner"), b"pin").expect("foreign pin");
        provider
            .write_marker(
                &target(),
                &StateMarker {
                    schema: EbpfNetPolicyDomain::MARKER_SCHEMA.into(),
                    revision: "revision".into(),
                    pins: vec![owned.clone()],
                },
            )
            .expect("write marker");
        provider.remove(&target()).expect("remove resource");
        assert!(!pins.join(owned).exists());
        assert!(!pins.join("audit").exists());
        assert!(pins.join("another-owner").exists());
    }

    #[test]
    fn artifact_paths_cannot_escape_the_selected_package() {
        let temporary = tempdir().expect("temporary directory");
        let immutable = temporary.path().join("store");
        let package = immutable.join("package");
        fs::create_dir_all(&package).expect("package directory");
        fs::write(temporary.path().join("outside"), b"outside").expect("outside file");
        let reference = package.join("../outside").to_string_lossy().into_owned();
        assert!(resolve_artifact_path(&reference, &immutable).is_err());
    }

    #[test]
    fn lsm_duplicate_pin_identity_is_rejected() {
        let request = PolicySetRequest {
            policies: vec![
                LsmPolicySelection {
                    name: "a-b".into(),
                    programs: vec!["c".into()],
                    ..lsm_policy(Path::new("/nix/store/test"))
                },
                LsmPolicySelection {
                    name: "a".into(),
                    programs: vec!["b-c".into()],
                    ..lsm_policy(Path::new("/nix/store/test"))
                },
            ],
        };
        assert!(validate_request::<EbpfLsmDomain>(&request).is_err());
    }

    #[test]
    fn net_cgroup_must_stay_beneath_the_unified_hierarchy() {
        let request = PolicySetRequest {
            policies: vec![NetPolicySelection {
                cgroup: "/run/not-a-cgroup".into(),
                ..net_policy(Path::new("/nix/store/test"))
            }],
        };
        assert!(validate_request::<EbpfNetPolicyDomain>(&request).is_err());
    }
}
