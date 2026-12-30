//! Nix store roots for package generations and independently retained effects.
//!
//! Generation roots retain immutable module and payload inputs. Effect roots
//! survive removal of a generation while persistent state or recovery still
//! needs its handler. Root names are content hashes of logical ownership keys.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, ensure};
use aos_activation::adapter::FixedRuntimeControl;
use aos_core::Sha256Digest;
use aos_module_format::graph::{Effect, Handler};

use super::handler::HandlerArtifacts;
use super::process::{ProcessOutput, run_bounded};
use super::transaction::DeploymentStore;
use aos_deployment_format::model::Deployment;

// Include argument pointers and terminators, leaving room for the executable
// and scrubbed environment even under a small exec argument budget.
const VALIDITY_ARGUMENT_BYTES: usize = 64 * 1024;

/// Reports authentication and any registration verified during that admission.
///
/// A registration proof belongs to one admission call and one selected store.
/// Retention consumes it immediately; subsequent dispatches admit again.
#[derive(Debug)]
pub struct AdmittedArtifact {
    registration: Option<StoreRegistration>,
}

#[derive(Debug, Eq, PartialEq)]
struct StoreRegistration {
    root: String,
    executable: OsString,
    arguments: Vec<OsString>,
    environment: Vec<(OsString, Option<OsString>)>,
}

impl StoreRegistration {
    // Capture the configured store route before adding query arguments. The
    // same Nix executable can address different stores, including test stores.
    fn new(root: &str, command: &Command) -> Self {
        Self {
            root: root.to_owned(),
            executable: command.get_program().to_owned(),
            arguments: command
                .get_args()
                .map(|argument| argument.to_owned())
                .collect(),
            environment: command
                .get_envs()
                .map(|(key, value)| (key.to_owned(), value.map(|value| value.to_owned())))
                .collect(),
        }
    }
}

impl AdmittedArtifact {
    /// Reports authentication without a store-registration proof.
    ///
    /// Retention checks database validity separately for this result.
    #[must_use]
    pub const fn authenticated() -> Self {
        Self { registration: None }
    }

    /// Records authentication together with an exact selected-store registration proof.
    pub(crate) fn registered(root: &str, command: &Command) -> Self {
        Self {
            registration: Some(StoreRegistration::new(root, command)),
        }
    }

    fn registered_in(self, root: &str, executable: &Path) -> Result<bool> {
        let mut command = Command::new(executable);
        aos_nix::configure_aos_nix_store(&mut command)?;
        Ok(self.registration == Some(StoreRegistration::new(root, &command)))
    }
}

/// Admits exact output roots using authenticated registry or retained-generation evidence.
pub trait ArtifactAdmission {
    /// Admits a canonical output identity before it can be rooted or executed.
    ///
    /// # Errors
    /// Returns an error when the output is not covered by the resolver's evidence.
    fn admit(&mut self, root: &str) -> Result<AdmittedArtifact>;

    /// Admits a batch of canonical output identities before they can be rooted or executed.
    ///
    /// The default implementation checks each root sequentially through [`Self::admit`].
    /// Implementations backed by a local store may verify distinct roots in parallel while
    /// preserving fail-closed semantics.
    ///
    /// # Errors
    /// Returns an error when any output is not covered by the resolver's evidence or fails
    /// verification.
    fn admit_batch(&mut self, roots: &[&str]) -> Result<Vec<AdmittedArtifact>> {
        roots.iter().map(|root| self.admit(root)).collect()
    }
}

/// Verifies existing effect roots without creating roots or executing handlers.
///
/// Admission remains bound to the original authenticated artifact. Every
/// process effect must also retain its own exact recovery root, even when
/// several effects share the same artifact.
///
/// # Errors
/// Returns an error for an unavailable retention directory, a missing or
/// substituted effect root, or an artifact rejected by its original admission.
pub fn verify_retained_handlers<A: ArtifactAdmission>(
    directory: &Path,
    effects: &[&Effect],
    admission: &mut A,
) -> Result<()> {
    ensure!(
        std::fs::symlink_metadata(directory)?.file_type().is_dir(),
        "handler retention directory is not a real directory"
    );
    let mut admitted = BTreeSet::new();
    for effect in effects {
        if let Handler::Process { artifact, .. } = &effect.handler {
            let key = NixStore::<A>::effect_key(effect, artifact)?;
            let link = directory.join(Sha256Digest::of_bytes(key.as_bytes()).hex());
            ensure!(
                std::fs::read_link(&link)? == Path::new(artifact),
                "retained handler root differs from its original artifact"
            );
            if admitted.insert(artifact) {
                admission.admit(artifact)?;
            }
        }
    }
    Ok(())
}

/// Roots admitted artifacts through an explicitly selected Nix store executable.
pub struct NixStore<A> {
    executable: PathBuf,
    directory: PathBuf,
    admission: A,
}

impl<A: ArtifactAdmission> NixStore<A> {
    /// Opens a retention directory supplied by the owning APM profile.
    ///
    /// The caller supplies its AOS-built `nix-store` executable and a private
    /// directory whose parents are controlled by the profile owner.
    ///
    /// # Errors
    /// Returns an error for a non-absolute executable or an unusable retention directory.
    pub fn open(executable: PathBuf, directory: PathBuf, admission: A) -> Result<Self> {
        ensure!(
            executable.is_absolute() && directory.is_absolute(),
            "store retention paths must be absolute"
        );
        std::fs::create_dir_all(&directory)?;
        ensure!(
            std::fs::symlink_metadata(&directory)?.file_type().is_dir(),
            "retention root is not a directory"
        );
        Ok(Self {
            executable,
            directory,
            admission,
        })
    }

    fn pin(&mut self, key: &str, root: &str) -> Result<()> {
        let admitted = self.admission.admit(root)?;
        if !admitted.registered_in(root, &self.executable)? {
            self.check_validity(&BTreeSet::from([root]))?;
        }
        self.pin_validated(key, root)
    }

    fn admit_roots(&mut self, roots: &BTreeSet<&str>) -> Result<()> {
        let ordered: Vec<&str> = roots.iter().copied().collect();
        let admitted = self.admission.admit_batch(&ordered)?;
        ensure!(
            admitted.len() == ordered.len(),
            "admission batch returned mismatched proof count"
        );
        let mut unchecked = BTreeSet::new();
        for (root, proof) in ordered.into_iter().zip(admitted) {
            if !proof.registered_in(root, &self.executable)? {
                unchecked.insert(root);
            }
        }
        self.check_validity(&unchecked)
    }

    fn check_validity(&self, roots: &BTreeSet<&str>) -> Result<()> {
        let mut batch = Vec::new();
        let mut bytes = 0;
        for root in roots {
            let argument_bytes = root.len() + 1 + std::mem::size_of::<usize>();
            ensure!(
                argument_bytes <= VALIDITY_ARGUMENT_BYTES,
                "store root exceeds validity argument budget"
            );
            if bytes + argument_bytes > VALIDITY_ARGUMENT_BYTES {
                self.check_validity_batch(&batch)?;
                batch.clear();
                bytes = 0;
            }
            batch.push(*root);
            bytes += argument_bytes;
        }
        if !batch.is_empty() {
            self.check_validity_batch(&batch)?;
        }
        Ok(())
    }

    fn check_validity_batch(&self, roots: &[&str]) -> Result<()> {
        // Query the selected store's database, not the evaluator process's
        // filesystem. Large valid graphs use bounded argv chunks; every chunk
        // succeeds before any ownership link is created by the caller.
        let mut validity = Command::new(&self.executable);
        validity.arg("--check-validity").args(roots);
        let checked = run_store_command(&mut validity)?;
        ensure!(
            checked.status.success(),
            "deployment artifact has not been realized: {}",
            String::from_utf8_lossy(&checked.stderr)
        );
        Ok(())
    }

    // Admission and database validity are scoped to the current retention
    // call. No subsequent dispatch or retention call inherits these checks.
    fn pin_validated(&mut self, key: &str, root: &str) -> Result<()> {
        let link = self
            .directory
            .join(Sha256Digest::of_bytes(key.as_bytes()).hex());
        if let Ok(existing) = std::fs::read_link(&link) {
            ensure!(
                existing == Path::new(root),
                "retention key already names another artifact"
            );
            return Ok(());
        }
        let mut command = Command::new(&self.executable);
        command
            .args(["--add-root"])
            .arg(&link)
            .args(["--indirect", "--realise", root]);
        // Retention may register an existing path, but cannot fetch or build it.
        command.args([
            "--option",
            "substitute",
            "false",
            "--option",
            "max-jobs",
            "0",
            "--option",
            "builders",
            "",
        ]);
        let output = run_store_command(&mut command)?;
        ensure!(
            output.status.success(),
            "store retention command failed: {}",
            output.status
        );
        ensure!(
            std::fs::read_link(&link)? == Path::new(root),
            "store created an unexpected retention root"
        );
        std::fs::File::open(&self.directory)?.sync_all()?;
        Ok(())
    }

    fn unpin(&self, key: &str) -> Result<()> {
        let link = self
            .directory
            .join(Sha256Digest::of_bytes(key.as_bytes()).hex());
        match std::fs::remove_file(link) {
            Ok(()) => std::fs::File::open(&self.directory)?.sync_all()?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        Ok(())
    }

    fn effect_key(effect: &Effect, artifact: &str) -> Result<String> {
        Ok(format!(
            "effect:{}:{artifact}",
            serde_json::to_string(&effect.identity)?
        ))
    }
}

impl<A: ArtifactAdmission> HandlerArtifacts for NixStore<A> {
    fn retain(&mut self, effect: &Effect) -> Result<()> {
        if let Handler::Process { artifact, .. } = &effect.handler {
            self.pin(&Self::effect_key(effect, artifact)?, artifact)?;
        }
        Ok(())
    }

    fn retain_batch(&mut self, effects: &[&Effect]) -> Result<()> {
        let roots = effects
            .iter()
            .filter_map(|effect| match &effect.handler {
                Handler::Process { artifact, .. } => Some(artifact.as_str()),
                _ => None,
            })
            .collect::<BTreeSet<_>>();
        self.admit_roots(&roots)?;

        for effect in effects {
            if let Handler::Process { artifact, .. } = &effect.handler {
                self.pin_validated(&Self::effect_key(effect, artifact)?, artifact)?;
            }
        }
        Ok(())
    }

    fn release(&mut self, effect: &Effect) -> Result<()> {
        if let Handler::Process { artifact, .. } = &effect.handler {
            self.unpin(&Self::effect_key(effect, artifact)?)?;
        }
        Ok(())
    }
}

impl<A: ArtifactAdmission> DeploymentStore for NixStore<A> {
    fn retain_generation(&mut self, generation: &str, deployment: &Deployment) -> Result<()> {
        let roots = generation_roots(deployment);
        self.admit_roots(&roots)?;
        for root in roots {
            self.pin_validated(&format!("generation:{generation}:{root}"), root)?;
        }
        Ok(())
    }

    fn release_generation(&mut self, generation: &str, deployment: &Deployment) -> Result<()> {
        for root in generation_roots(deployment) {
            self.unpin(&format!("generation:{generation}:{root}"))?;
        }
        Ok(())
    }
}

fn run_store_command(command: &mut Command) -> Result<ProcessOutput> {
    aos_nix::configure_aos_nix_store(command)?;
    let environment = command
        .get_envs()
        .filter_map(|(key, value)| value.map(|value| (key.to_owned(), value.to_owned())))
        .collect::<Vec<_>>();
    run_bounded(
        command,
        None,
        64 * 1024,
        &FixedRuntimeControl::new(60_000),
        &environment,
    )
    .context("accessing the selected Nix store for deployment retention")
}

/// Collects immutable payload, source, and runtime roots required by a deployment.
pub fn generation_roots(deployment: &Deployment) -> BTreeSet<&str> {
    let mut roots: BTreeSet<_> = deployment.inputs().iter().map(String::as_str).collect();
    for artifact in deployment.artifacts() {
        roots.insert(artifact.path.as_str());
    }
    for package in deployment.packages() {
        roots.insert(package.config_root.as_str());
    }
    roots
}

#[cfg(test)]
mod tests;
