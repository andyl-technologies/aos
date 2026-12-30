//! Native deployment execution for authenticated image and bootstrap callers.
//!
//! The caller's verified image command supplies the admission document's byte
//! digest. That digest binds an immutable NAR catalog to existing image trust;
//! it does not authenticate an arbitrary catalog on its own. Retained receipts
//! preserve that authorization across recovery, while live NAR verification
//! checks every rooted or executable artifact against its admitted identity.
//!
//! An immutable input directory contains `packages.json` (the native resolved
//! package set) and `transaction.json` (its checked desired transaction).
//! The separate admission artifact precedes the transaction:
//!
//! ```json
//! {"schema":"aos.package.admission","roots":[{"storePath":"/nix/store/00000000000000000000000000000000-source","narHash":"sha256:...","narSize":1,"references":[]}]}
//! ```

mod apply;
mod bootstrap;
pub(crate) mod container;
mod evaluate;
mod observer;
mod profile;
mod trust;

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use aos_activation::adapter::CancellationToken;
use aos_core::Sha256Digest;
use aos_deployment::document::{
    read_descriptor_in, read_immutable_document_in, read_regular_store_document_in,
};
use aos_deployment::input::read_evaluation_input;
use aos_deployment::retention::ArtifactAdmission;
use aos_deployment_format::input::EvaluationInput;
use aos_deployment_format::model::Deployment;
use aos_module_format::graph::GRAPH_LIMITS;
use serde::{Deserialize, Serialize};

pub use apply::{apply, apply_after_recovery, verify};
pub use bootstrap::{
    RecoveredPublication, SourceAuthorization, apply_with_sources, recover_profile_publication,
};
pub use evaluate::{RetainedDeclarations, evaluate_input, retained_declarations};
pub(crate) use evaluate::{os_requirements, validate_target_os, validated_declarations};
pub(crate) use observer::{configure_profile_observer, configure_profile_observer_projected};
pub(crate) use trust::{TrustedRoots, image_receipt_root};

// Sibling submodules (`bootstrap`, `container`, `evaluate`) reuse these helpers.
use profile::apply_profile;
#[cfg(test)]
use trust::ImageCatalogDocument;
use trust::{persist_receipt, prepare, validate_state_location};

#[derive(clap::Args)]
pub struct NativeDeploymentArgs {
    /// Read the immutable native transaction directory.
    #[arg(long)]
    input: PathBuf,
    /// Use the private native generation and effect journals.
    #[arg(long)]
    state_directory: PathBuf,
    /// Publish a completed host transaction through this system profile.
    #[arg(long)]
    profile: Option<PathBuf>,
    /// Use this absolute AOS-built Nix store executable.
    #[arg(long)]
    nix_store: PathBuf,
    /// Read the immutable image admission document.
    #[arg(long)]
    admission: PathBuf,
    /// Bind admission bytes to the verified image command's SHA-256 digest.
    #[arg(long)]
    admission_sha256: String,
}

impl NativeDeploymentArgs {
    /// Parses CLI arguments into a validated [`NativeDeploymentCommand`].
    ///
    /// # Errors
    ///
    /// Returns an error when `--admission-sha256` is not a valid SHA-256 digest.
    pub fn command(&self) -> Result<NativeDeploymentCommand> {
        Ok(NativeDeploymentCommand {
            input: self.input.clone(),
            state_directory: self.state_directory.clone(),
            profile: self.profile.clone(),
            nix_store: self.nix_store.clone(),
            admission: self.admission.clone(),
            admission_sha256: Sha256Digest::parse(&self.admission_sha256)?,
        })
    }
}

/// Supplies an immutable native transaction and its verified image authority.
pub struct NativeDeploymentCommand {
    /// Contains native `packages.json` and `transaction.json` documents.
    pub input: PathBuf,
    /// Holds the private generation, effect, and authorization receipts.
    pub state_directory: PathBuf,
    /// Publishes host payloads and metadata through the authoritative profile.
    pub profile: Option<PathBuf>,
    /// Selects the AOS-built Nix store executable explicitly.
    pub nix_store: PathBuf,
    /// Identifies the separate immutable admission document.
    pub admission: PathBuf,
    /// Binds the admission bytes to the caller's verified image command.
    pub admission_sha256: Sha256Digest,
}

/// Resolves a retained descriptor and checks its exact committed source context.
///
/// # Errors
/// Returns an error for invalid transport aliases, inaccessible documents,
/// missing descriptor retention, or mismatched scope and package selection.
pub fn read_retained_evaluation_in(
    path: &Path,
    desired: &Deployment,
    nix_store: &Path,
    cancellation: &CancellationToken,
) -> Result<(PathBuf, EvaluationInput)> {
    let (identity, bytes) = read_descriptor_in(path, nix_store, cancellation)?;
    let (root, _) = aos_deployment::nix::store_root_and_suffix(&identity)?;
    let root = root.to_str().context("descriptor root is not UTF-8")?;
    ensure!(
        desired.inputs().iter().any(|input| input == root),
        "committed native deployment does not retain its evaluation descriptor"
    );
    let input = EvaluationInput::decode(&bytes)?;
    ensure!(
        input.scope == desired.scope() && input.packages == desired.resolved(),
        "retained evaluation descriptor differs from committed scope or packages"
    );
    for companion in input
        .module_envelopes
        .values()
        .chain(input.package_envelopes.values())
    {
        ensure!(
            desired
                .inputs()
                .iter()
                .any(|root| Path::new(root) == companion),
            "committed deployment does not retain its package envelope"
        );
    }
    os_requirements(&input, nix_store, cancellation)?;
    Ok((identity, input))
}

/// Preserves the explicit evaluation roles and ordering owned by a profile.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EvaluationInputs {
    #[serde(default, rename = "osRelease")]
    pub(crate) os_release: Option<aos_module_docs::runtime::OsRelease>,
    pub(crate) library: PathBuf,
    pub(crate) configuration: Vec<PathBuf>,
    #[serde(default, rename = "runtimeConfiguration")]
    pub(crate) runtime_configuration: Vec<PathBuf>,
    #[serde(default, rename = "supplementalInputs")]
    pub(crate) supplemental_inputs: Vec<PathBuf>,
}

impl EvaluationInputs {
    pub(crate) fn read(path: &Path) -> Result<Self> {
        let input = read_evaluation_input(path)?;
        Ok(Self {
            os_release: input.os_release,
            library: input.library,
            configuration: input.configuration,
            runtime_configuration: input.runtime_configuration,
            supplemental_inputs: input.supplemental_inputs,
        })
    }

    pub(crate) fn admit(
        &self,
        deployment: &Deployment,
        admission: &mut impl ArtifactAdmission,
    ) -> Result<()> {
        let mut roots = Vec::new();
        for path in std::iter::once(&self.library)
            .chain(&self.configuration)
            .chain(&self.runtime_configuration)
            .chain(&self.supplemental_inputs)
        {
            let (root, _) = aos_deployment::nix::store_root_and_suffix(path)?;
            let root = root
                .to_str()
                .context("evaluation input is not UTF-8")?
                .to_owned();
            ensure!(
                deployment.inputs().iter().any(|input| input == &root),
                "evaluation input is not retained by its deployment"
            );
            roots.push(root);
        }
        let root_refs: Vec<&str> = roots.iter().map(String::as_str).collect();
        admission.admit_batch(&root_refs)?;
        Ok(())
    }

    pub(crate) fn retain_descriptor(
        path: &Path,
        generation: &crate::profile::Generation,
    ) -> Result<()> {
        let executable = crate::install::native::packaged_path("AOS_NIX_STORE")?;
        let (identity, _) = read_descriptor_in(path, &executable, &CancellationToken::default())?;
        std::os::unix::fs::symlink(identity, generation.path.join("evaluation.json"))?;
        Ok(())
    }
}

/// Reads a bounded regular file from `path` without following symlinks.
///
/// Opens `path` with `O_NOFOLLOW | O_NONBLOCK`, rejects non-regular files such
/// as symlinks or FIFOs without TOCTOU races, and caps the read at `max_bytes`.
///
/// # Errors
///
/// Returns an error if `path` cannot be opened, is a symlink or non-regular
/// file, exceeds `max_bytes`, or fails during reading.
pub fn read_regular_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>> {
    aos_fs::read_regular(path, aos_fs::RegularReadOptions::nofollow(max_bytes)).map_err(|error| {
        match error {
            aos_fs::FsError::NotRegularFile => {
                anyhow::anyhow!("native document must be a bounded regular file")
            }
            aos_fs::FsError::ExceedsLimit { .. } => {
                anyhow::anyhow!("native document exceeds its byte bound")
            }
            other => anyhow::Error::new(other)
                .context(format!("reading native document {}", path.display())),
        }
    })
}

/// Reads a bounded native document from `path`, verifying store immutability for `/nix/store` paths.
///
/// # Errors
///
/// Returns an error if `path` is not a regular file, exceeds `GRAPH_LIMITS.max_bytes`,
/// fails `/nix/store` immutability verification, or cannot be read.
pub fn read_regular_document(path: &Path) -> Result<Vec<u8>> {
    if path.starts_with("/nix/store") {
        let executable = crate::install::native::packaged_path("AOS_NIX_STORE")?;
        return read_immutable_document_in(path, &executable, &CancellationToken::default());
    }
    read_regular_bounded(path, GRAPH_LIMITS.max_bytes)
}
