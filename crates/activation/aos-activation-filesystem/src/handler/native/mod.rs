//! Native filesystem effects and durable path claims.
//!
//! Claims own typed entries at exact paths across filesystem rematerialization.
//! Device and inode checks guard immediate mutations, rather than durable custody.
//! Existing unclaimed paths are never adopted. Removing a directory releases
//! its claimed namespace, including contents, under the runtime's lifetime policy.
//! Persistent retention is controlled by the activation runtime.

mod apply;
mod claims;
mod observe;
#[cfg(test)]
mod tests;

use super::*;
use aos_activation::activation::Invocation as NativeInvocation;

use claims::{Claim, Input, default_max_bytes};

/// Implements native filesystem operations against private durable claims.
///
/// Custody follows the claimed path and entry kind across filesystem
/// rematerialization. Observation checks desired metadata, copied contents,
/// and immutable link targets; mutable file contents remain application-owned.
pub struct NativeFilesystem {
    state_root: PathBuf,
    roots: Vec<PathBuf>,
    immutable_roots: Vec<PathBuf>,
}

impl NativeFilesystem {
    /// Selects production state and mutable path roots.
    pub fn production() -> Self {
        Self {
            state_root: "/var/lib/aos/native-filesystem".into(),
            immutable_roots: vec!["/nix/store".into()],
            // Platform directories remain shared roots even when their containing
            // /var tree is mutable. Effects may own entries beneath them only.
            roots: [
                "/run",
                "/var",
                "/var/lib",
                "/var/log",
                "/var/etc",
                "/var/cache",
                "/var/spool",
                "/var/tmp",
                "/var/home",
                "/var/srv",
                "/var/roothome",
                "/etc",
                "/opt",
                "/nix/var/nix/gcroots",
            ]
            .into_iter()
            .map(PathBuf::from)
            .collect(),
        }
    }

    /// Handles one resolved native invocation.
    ///
    /// # Errors
    /// Returns an error for invalid inputs, conflicting claims, unsafe paths,
    /// failed mutation, or an incompatible process action.
    pub fn handle(&self, purpose: &str, bytes: &[u8]) -> Result<Vec<u8>> {
        let invocation: NativeInvocation = serde_json::from_slice(bytes)?;
        validate_purpose_action(purpose, invocation.action)?;
        let identity = &invocation.effect.identity;
        let domain = identity
            .iter()
            .position(|part| part == "filesystem")
            .context("filesystem invocation has no domain identity")?;
        let operation = identity
            .get(domain + 1)
            .context("filesystem operation is absent")?;
        if operation == "view" {
            return self.view(purpose, &invocation);
        }
        ensure!(
            matches!(
                operation.as_str(),
                "directory"
                    | "allocate"
                    | "persistentAllocate"
                    | "entry"
                    | "privilegedExecutable"
                    | "symlinkTree"
            ),
            "unknown filesystem operation"
        );
        validate_provider_owned_path(
            &self.state_root,
            &self.roots.iter().map(PathBuf::as_path).collect::<Vec<_>>(),
        )?;
        let _lock = StateDirLock::acquire_with(
            &self.state_root,
            "mutation.lock",
            LockMode::Timeout(Duration::from_millis(invocation.effect.timeout_ms)),
        )?;
        let input = parse_operation_input(operation, &invocation.input)?;
        self.validate_path(&input.path, input.kind == "symlink-tree")?;
        let claim_path = self.claim_path(&invocation.id);
        let claim: Option<Claim> = read_private_record(&claim_path, "native filesystem claim")?;
        if let Some(claim) = &claim {
            ensure!(
                claim.id == invocation.id,
                "filesystem claim belongs to another effect"
            );
        }
        let output = match purpose {
            "observe" => self.observe(&invocation, &input, claim.as_ref())?,
            "remove" => self.handle_remove(&input, &claim_path, claim.as_ref())?,
            "apply" => self.handle_apply(operation, &invocation, &input, &claim_path, claim.as_ref())?,
            _ => bail!("unsupported native filesystem action"),
        };
        Ok(serde_json::to_vec(&output)?)
    }
}

fn parse_operation_input(operation: &str, raw_input: &serde_json::Value) -> Result<Input> {
    let mut input: Input = if operation == "privilegedExecutable" {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Privileged {
            name: String,
            source: PathBuf,
            owner: String,
            group: String,
            mode: String,
        }
        let privileged: Privileged = serde_json::from_value(raw_input.clone())?;
        ensure!(
            !privileged.name.is_empty()
                && privileged
                    .name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
                && privileged.name != "."
                && privileged.name != "..",
            "invalid privileged executable name"
        );
        Input {
            path: Path::new("/run/wrappers/bin").join(privileged.name),
            mode: privileged.mode,
            owner: Some(privileged.owner),
            group: Some(privileged.group),
            kind: "copied-file".into(),
            source_path: Some(privileged.source),
            max_bytes: default_max_bytes(),
            parent_resource: None,
        }
    } else {
        serde_json::from_value(raw_input.clone())?
    };
    if operation == "symlinkTree" {
        input.kind = "symlink-tree".into();
    }
    Ok(input)
}

impl NativeProvider for NativeFilesystem {
    fn handle(&self, purpose: &str, input: &[u8]) -> Result<Vec<u8>> {
        Self::handle(self, purpose, input)
    }
}
