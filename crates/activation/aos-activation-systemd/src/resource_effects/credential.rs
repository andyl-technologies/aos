//! Delivers bounded credentials into private views without exposing plaintext in ownership records.
//!
//! Private JSON ownership records retain hashes rather than credential bytes:
//!
//! ```json
//! {"owner":"effect-id","revision":"...","source":"/run/credentials/@system/name",
//! "encrypted":false,"source_digest":"...","view":"/run/aos/credential-views/key/credential",
//! "view_digest":"...","previous_view_digest":null,"complete":true}
//! ```

use std::fs;
use std::io::{Read, Seek, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail, ensure};
use aos_activation::activation::{Action, Invocation};
use aos_activation::provider::Observation;
use rustix::fs::{StatVfsMountFlags, statfs, statvfs};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{
    atomic_write, digest, key, normalized_path, private_directory, read_regular,
    reject_symlink_ancestors, state_path,
};

const ENCRYPTED_ROOTS: [&str; 3] = [
    "/run/credstore.encrypted",
    "/etc/credstore.encrypted",
    "/usr/lib/credstore.encrypted",
];
const CLEAR_ROOT: &str = "/run/credentials/@system";
const HOST_CLEAR_ROOT: &str = "/run/host/credentials";
const VIEW_ROOT: &str = "/run/aos/credential-views";
const LIMIT: u64 = 1_048_576;
const RAMFS_MAGIC: i64 = 0x8584_58f6;
const TMPFS_MAGIC: i64 = 0x0102_1994;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    resource: Option<String>,
    #[serde(default = "system")]
    scope: String,
    #[serde(default)]
    encrypted: bool,
    #[serde(default)]
    container: bool,
}

fn system() -> String {
    "system".into()
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct OwnedState {
    owner: String,
    revision: String,
    source: PathBuf,
    encrypted: bool,
    source_digest: String,
    view: PathBuf,
    view_digest: String,
    previous_view_digest: Option<String>,
    complete: bool,
}

fn validate_host_credential_custody(path: &Path, root: &Path, check_mount: bool) -> Result<()> {
    reject_symlink_ancestors(path)?;

    let root_meta = fs::symlink_metadata(root)
        .with_context(|| format!("inspect host credential root {}", root.display()))?;
    ensure!(
        root_meta.is_dir() && !root_meta.file_type().is_symlink(),
        "host credential root is not a real directory"
    );
    ensure!(
        root_meta.uid() == 0 && (root_meta.permissions().mode() & 0o022) == 0,
        "host credential root has untrusted ownership or write permissions"
    );

    if check_mount {
        let fs_info = statfs(root)
            .with_context(|| format!("statfs host credential root {}", root.display()))?;
        let fs_type = i64::from(fs_info.f_type);
        ensure!(
            fs_type == RAMFS_MAGIC || fs_type == TMPFS_MAGIC,
            "host credential root is not backed by ramfs or tmpfs"
        );
        let vfs_info = statvfs(root)
            .with_context(|| format!("statvfs host credential root {}", root.display()))?;
        ensure!(
            vfs_info.f_flag.contains(StatVfsMountFlags::RDONLY),
            "host credential root must be mounted read-only"
        );
    }

    let leaf_meta = fs::symlink_metadata(path)
        .with_context(|| format!("inspect host credential leaf {}", path.display()))?;
    ensure!(
        leaf_meta.is_file() && !leaf_meta.file_type().is_symlink(),
        "host credential leaf is not a regular file"
    );
    ensure!(
        leaf_meta.uid() == 0 && (leaf_meta.permissions().mode() & 0o077) == 0,
        "host credential leaf has untrusted ownership or permissions"
    );
    Ok(())
}

fn resolve_source_in_roots(
    input: &Input,
    clear_root: &Path,
    host_clear_root: &Path,
    check_host_mount: bool,
) -> Result<PathBuf> {
    ensure!(
        input.scope == "system",
        "user credential scope is unavailable"
    );
    ensure!(
        input.name.is_some() != input.resource.is_some(),
        "exactly one credential name or resource is required"
    );
    if let Some(name) = &input.name {
        ensure!(
            !name.is_empty()
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
                && name != "."
                && name != "..",
            "invalid credential name"
        );
        if !input.encrypted {
            let system_candidate = clear_root.join(name);
            if !input.container {
                return Ok(system_candidate);
            }
            let host_candidate = host_clear_root.join(name);
            let mut candidates = Vec::new();
            if read_regular(&system_candidate, LIMIT)?.is_some() {
                candidates.push((system_candidate.clone(), false));
            }
            if read_regular(&host_candidate, LIMIT)?.is_some() {
                candidates.push((host_candidate, true));
            }
            ensure!(
                candidates.len() <= 1,
                "cleartext credential source is ambiguous across system and host roots"
            );
            return match candidates.pop() {
                Some((path, true)) => {
                    validate_host_credential_custody(&path, host_clear_root, check_host_mount)?;
                    Ok(path)
                }
                Some((path, false)) => Ok(path),
                None => Ok(system_candidate),
            };
        }
        let mut candidates = Vec::new();
        for root in ENCRYPTED_ROOTS {
            let candidate = Path::new(root).join(name);
            if read_regular(&candidate, LIMIT)?.is_some() {
                candidates.push(candidate);
            }
        }
        ensure!(
            candidates.len() == 1,
            "encrypted credential source is unavailable or ambiguous"
        );
        return candidates
            .pop()
            .context("encrypted credential source missing");
    }
    let path = normalized_path(
        input
            .resource
            .as_deref()
            .context("credential resource missing")?,
    )?;
    let mut roots: Vec<&Path> = if input.encrypted {
        ENCRYPTED_ROOTS.iter().map(Path::new).collect()
    } else {
        vec![clear_root, Path::new(VIEW_ROOT)]
    };
    if input.container && !input.encrypted {
        roots.push(host_clear_root);
    }
    ensure!(
        roots
            .iter()
            .any(|root| path.starts_with(root) && path != *root),
        "credential source is outside authorized roots"
    );
    if input.container && !input.encrypted && path.starts_with(host_clear_root) {
        validate_host_credential_custody(path, host_clear_root, check_host_mount)?;
    }
    Ok(path.into())
}

fn source(input: &Input) -> Result<PathBuf> {
    resolve_source_in_roots(
        input,
        Path::new(CLEAR_ROOT),
        Path::new(HOST_CLEAR_ROOT),
        true,
    )
}

fn view(invocation: &Invocation) -> PathBuf {
    Path::new(VIEW_ROOT)
        .join(key(&invocation.id))
        .join("credential")
}

fn owned_digest(owned_state: &OwnedState, bytes: &[u8]) -> bool {
    let actual = digest(bytes);
    actual == owned_state.view_digest
        || (!owned_state.complete && owned_state.previous_view_digest.as_ref() == Some(&actual))
}

fn validate_owned_state(invocation: &Invocation, owned_state: &OwnedState) -> Result<()> {
    ensure!(
        owned_state.owner == invocation.id && owned_state.view == view(invocation),
        "credential ownership record owner differs"
    );
    if let Some(bytes) = read_regular(&owned_state.view, LIMIT)? {
        let metadata = fs::symlink_metadata(&owned_state.view)?;
        ensure!(
            metadata.uid() == 0
                && metadata.permissions().mode() & 0o777 == 0o600
                && owned_digest(owned_state, &bytes),
            "credential view differs from ownership record"
        );
    }
    Ok(())
}

fn decrypt(program: Option<&str>, source_bytes: &[u8], input: &Input) -> Result<Vec<u8>> {
    let program = program.context("encrypted delivery requires pinned systemd-creds")?;
    let path = normalized_path(program)?;
    ensure!(
        path.starts_with("/nix/store") && path.components().count() >= 5,
        "systemd-creds is not an immutable store executable"
    );
    let mut command = Command::new(path);
    command.arg("decrypt");
    if let Some(name) = &input.name {
        command.arg(format!("--name={name}"));
    }
    let mut snapshot = tempfile::tempfile()?;
    snapshot.write_all(source_bytes)?;
    snapshot.rewind()?;
    command
        .arg("-")
        .arg("-")
        .stdin(Stdio::from(snapshot))
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = command
        .spawn()
        .context("cannot launch pinned credential decryptor")?;
    let mut bytes = Vec::new();
    child
        .stdout
        .take()
        .context("decryptor has no output channel")?
        .take(LIMIT + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > LIMIT {
        let _ = child.kill();
        let _ = child.wait();
        bail!("decrypted credential exceeds byte limit");
    }
    ensure!(
        child.wait()?.success(),
        "encrypted credential could not be decrypted"
    );
    Ok(bytes)
}

/// Delivers, revokes, or observes a private credential view.
///
/// # Errors
/// Returns an error for unavailable or ambiguous sources, unauthorized paths,
/// changed owned bytes, or unsuccessful encrypted delivery.
pub(super) fn execute(invocation: &Invocation, action: &str, creds: Option<&str>) -> Result<Value> {
    let input: Input = serde_json::from_value(invocation.input.clone())?;
    let path = state_path(invocation, "credential");
    let previous: Option<OwnedState> = read_regular(&path, LIMIT)?
        .map(|bytes| serde_json::from_slice(&bytes))
        .transpose()?;
    if let Some(owned_state) = &previous {
        validate_owned_state(invocation, owned_state)?;
    }
    let destination = view(invocation);
    let outputs = json!({"path":destination,"resource":destination});

    if action == "remove" {
        if let Some(owned_state) = previous {
            if read_regular(&owned_state.view, LIMIT)?.is_some() {
                fs::remove_file(&owned_state.view)?;
            }
            fs::remove_file(path)?;
        } else {
            ensure!(
                read_regular(&destination, LIMIT)?.is_none(),
                "credential view exists without ownership record"
            );
        }
        return Ok(json!({}));
    }
    if action == "observe" {
        return Ok(
            match observe(invocation, &input, previous.as_ref(), &destination, outputs) {
                Ok(observation) => observation.into_wire_json(),
                Err(_) => Observation::Indeterminate.into_wire_json(),
            },
        );
    }

    let source = source(&input)?;
    let source_bytes = read_regular(&source, LIMIT)?.context("credential source is unavailable")?;
    let bytes = if input.encrypted {
        decrypt(creds, &source_bytes, &input)?
    } else {
        source_bytes.clone()
    };
    let mut owned_state = OwnedState {
        owner: invocation.id.clone(),
        revision: invocation.revision.clone(),
        source,
        encrypted: input.encrypted,
        source_digest: digest(&source_bytes),
        view: destination.clone(),
        view_digest: digest(&bytes),
        // A retry can find the old generation still live; preserve its actual hash.
        previous_view_digest: read_regular(&destination, LIMIT)?.map(|bytes| digest(&bytes)),
        complete: false,
    };
    private_directory(path.parent().context("ownership record parent missing")?)?;
    private_directory(
        destination
            .parent()
            .context("credential view parent missing")?,
    )?;
    if previous.is_none() {
        ensure!(
            read_regular(&destination, LIMIT)?.is_none(),
            "credential view already exists without ownership record"
        );
    }

    // An interrupted replacement recognizes either exact owned byte generation.
    atomic_write(&path, &serde_json::to_vec(&owned_state)?, 0o600)?;
    atomic_write(&destination, &bytes, 0o600)?;
    owned_state.view_digest = digest(&bytes);
    owned_state.previous_view_digest = None;
    owned_state.complete = true;
    atomic_write(&path, &serde_json::to_vec(&owned_state)?, 0o600)?;
    Ok(outputs)
}

fn observe(
    invocation: &Invocation,
    input: &Input,
    owned_state: Option<&OwnedState>,
    destination: &Path,
    outputs: Value,
) -> Result<Observation> {
    let Some(owned_state) = owned_state else {
        ensure!(
            read_regular(destination, LIMIT)?.is_none(),
            "unowned credential view exists"
        );
        return Ok(if invocation.action == Action::Remove {
            Observation::Absent
        } else {
            Observation::RetrySafe
        });
    };
    if invocation.action == Action::Remove
        || !owned_state.complete
        || owned_state.revision != invocation.revision
        || read_regular(destination, LIMIT)?.is_none()
    {
        return Ok(Observation::RetrySafe);
    }
    let source = source(input)?;
    let bytes = read_regular(&source, LIMIT)?.context("credential source disappeared")?;
    if source != owned_state.source
        || input.encrypted != owned_state.encrypted
        || digest(&bytes) != owned_state.source_digest
    {
        return Ok(Observation::RetrySafe);
    }
    Ok(Observation::Current(outputs))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interrupted_credential_rotation_recognizes_only_retained_generations() {
        let mut owned_state = OwnedState {
            owner: "effect".into(),
            revision: "a".repeat(64),
            source: "/run/credentials/@system/source".into(),
            encrypted: false,
            source_digest: digest(b"new"),
            view: "/run/aos/credential-views/key/credential".into(),
            view_digest: digest(b"new"),
            previous_view_digest: Some(digest(b"old")),
            complete: false,
        };
        assert!(owned_digest(&owned_state, b"old"));
        assert!(owned_digest(&owned_state, b"new"));
        assert!(!owned_digest(&owned_state, b"foreign"));
        owned_state.complete = true;
        assert!(!owned_digest(&owned_state, b"old"));
        assert!(owned_digest(&owned_state, b"new"));
        let serialized = serde_json::to_string(&owned_state).unwrap();
        assert!(!serialized.contains("\"new\""));
        assert!(!serialized.contains("\"old\""));
    }

    #[test]
    fn delivery_requires_one_source_and_known_scope() {
        for value in [
            json!({}),
            json!({"name":"one","resource":"/run/credentials/@system/two"}),
            json!({"name":"../foreign"}),
            json!({"name":"valid","scope":"user"}),
            json!({"resource":"/etc/shadow"}),
            json!({"resource":"/run/credentials/@system/name","encrypted":true}),
        ] {
            let input: Input = serde_json::from_value(value).unwrap();
            assert!(source(&input).is_err());
        }
        let input: Input = serde_json::from_value(json!({"name":"service-secret"})).unwrap();
        assert_eq!(
            source(&input).unwrap(),
            Path::new(CLEAR_ROOT).join("service-secret")
        );
    }

    #[test]
    fn encrypted_delivery_cannot_fall_back_to_plaintext() {
        let input: Input =
            serde_json::from_value(json!({"name":"secret","encrypted":true})).unwrap();
        assert!(decrypt(None, b"ciphertext", &input).is_err());
        assert!(decrypt(Some("/usr/bin/systemd-creds"), b"ciphertext", &input).is_err());
    }

    #[test]
    fn host_credentials_rejected_when_not_container_or_when_encrypted() {
        let non_container: Input =
            serde_json::from_value(json!({"resource":"/run/host/credentials/api-key"})).unwrap();
        assert!(source(&non_container).is_err());

        let encrypted_container: Input = serde_json::from_value(json!({
            "resource":"/run/host/credentials/api-key",
            "encrypted":true,
            "container":true
        }))
        .unwrap();
        assert!(source(&encrypted_container).is_err());
    }

    #[test]
    fn container_cleartext_credential_fails_closed_on_ambiguity() {
        let dir = tempfile::tempdir().unwrap();
        let clear = dir.path().join("clear");
        let host = dir.path().join("host");
        fs::create_dir_all(&clear).unwrap();
        fs::create_dir_all(&host).unwrap();
        fs::write(clear.join("token"), b"a").unwrap();
        fs::write(host.join("token"), b"b").unwrap();

        let input: Input =
            serde_json::from_value(json!({"name":"token","container":true})).unwrap();
        assert!(resolve_source_in_roots(&input, &clear, &host, false).is_err());
    }
}
