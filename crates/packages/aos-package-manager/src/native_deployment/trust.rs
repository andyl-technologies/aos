//! Image admission catalogs, retained receipts, and store-root verification.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use aos_activation::adapter::CancellationToken;
use aos_core::Sha256Digest;
use aos_deployment::document::{read_descriptor_in, read_immutable_document_in};
use aos_deployment::retention::{AdmittedArtifact, ArtifactAdmission};
use aos_deployment::store::verification::verify_store_object_in;
use aos_deployment_format::admission::{AdmissionCatalog, AdmittedRoot};
use aos_deployment_format::model::{Deployment, ResolvedPackages};
use aos_module_format::graph::GRAPH_LIMITS;
use serde::{Deserialize, Serialize};

use super::{NativeDeploymentCommand, read_regular_document};

/// Locates an image root catalog document and pins its exact bytes.
///
/// The catalog lists the store roots the bootstrap image authenticated. The
/// serialized form is retained under the profile's `admissions` directory.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ImageCatalogDocument {
    pub(super) path: PathBuf,
    pub(super) digest: Sha256Digest,
}

/// Returns the exact canonical store root of a resolved image receipt.
///
/// Callers first resolve a bounded regular immutable document and verify its
/// bytes against the retained image digest. That original authority covers the
/// receipt's exact store-root file; its catalog covers every other artifact.
///
/// # Errors
/// Returns an error for a noncanonical store locator or a document below a root.
pub(crate) fn image_receipt_root(path: &Path) -> Result<String> {
    let (root, suffix) = aos_deployment::nix::store_root_and_suffix(path)?;
    ensure!(
        suffix.as_os_str().is_empty(),
        "admission must be an immutable regular store-root file"
    );
    Ok(root
        .to_str()
        .context("admission root is not UTF-8")?
        .to_owned())
}

/// Store roots listed by retained image catalogs, keyed by canonical root.
///
/// A root is accepted only when one of the loaded catalog documents lists it
/// with a matching NAR identity, or when it is a catalog document's own root.
/// Every other root is rejected.
pub(crate) struct TrustedRoots {
    executable: PathBuf,
    roots: BTreeMap<String, AdmittedRoot>,
    receipts: BTreeMap<String, ImageCatalogDocument>,
}

impl TrustedRoots {
    pub(crate) fn new(executable: PathBuf) -> Result<Self> {
        ensure!(
            executable.is_absolute(),
            "Nix store executable must be absolute"
        );
        Ok(Self {
            executable,
            roots: BTreeMap::new(),
            receipts: BTreeMap::new(),
        })
    }

    fn add(&mut self, receipt: ImageCatalogDocument) -> Result<String> {
        let (path, bytes) = read_descriptor_in(
            &receipt.path,
            &self.executable,
            &CancellationToken::default(),
        )
        .context("resolving immutable admission document")?;
        let root = image_receipt_root(&path)?;
        let catalog = AdmissionCatalog::decode(&bytes, receipt.digest)?;
        for record in catalog.roots().values().cloned() {
            if let Some(previous) = self.roots.get(&record.store_path) {
                ensure!(
                    previous == &record,
                    "retained receipts disagree about an artifact identity"
                );
            }
            self.roots.insert(record.store_path.clone(), record);
        }
        let receipt = ImageCatalogDocument { path, ..receipt };
        if let Some(previous) = self.receipts.get(&root) {
            ensure!(
                previous.digest == receipt.digest,
                "retained receipt root has conflicting digests"
            );
        }
        self.receipts.insert(root.clone(), receipt);
        Ok(root)
    }

    pub(crate) fn receipt_roots(&self) -> Vec<PathBuf> {
        self.receipts.keys().map(PathBuf::from).collect()
    }

    pub(crate) fn receipt_for(&self, root: &str) -> Result<Option<(PathBuf, Sha256Digest)>> {
        if let Some(receipt) = self.receipts.get(root) {
            return Ok(Some((receipt.path.clone(), receipt.digest)));
        }
        let Some(expected) = self.roots.get(root) else {
            return Ok(None);
        };
        for receipt in self.receipts.values() {
            let bytes = read_immutable_document_in(
                &receipt.path,
                &self.executable,
                &CancellationToken::default(),
            )?;
            ensure!(
                Sha256Digest::of_bytes(&bytes) == receipt.digest,
                "retained image receipt changed"
            );
            let catalog = AdmissionCatalog::decode(&bytes, receipt.digest)?;
            if catalog.roots().values().any(|record| record == expected) {
                return Ok(Some((receipt.path.clone(), receipt.digest)));
            }
        }
        anyhow::bail!("image-admitted root has no retained original receipt")
    }

    pub(crate) fn load_retained(&mut self, directory: &Path) -> Result<()> {
        let entries = match fs::read_dir(directory) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        for entry in entries {
            let entry = entry?;
            ensure!(
                entry.file_type()?.is_file(),
                "retained admission receipt must be a regular file"
            );
            let receipt = GRAPH_LIMITS.decode(
                &read_regular_document(&entry.path())?,
                "retained image authority",
            )?;
            self.add(receipt)?;
        }
        Ok(())
    }
}

impl ArtifactAdmission for TrustedRoots {
    fn admit(&mut self, root: &str) -> Result<AdmittedArtifact> {
        check_root(root)?;
        if let Some(receipt) = self.receipts.get(root) {
            // The receipt cannot contain its own NAR identity. Its document
            // remains bound to the original image authority on every admission.
            let bytes = read_immutable_document_in(
                &receipt.path,
                &self.executable,
                &CancellationToken::default(),
            )?;
            ensure!(
                Sha256Digest::of_bytes(&bytes) == receipt.digest,
                "retained image receipt changed"
            );
            return Ok(AdmittedArtifact::authenticated());
        }
        let admitted = self
            .roots
            .get(root)
            .with_context(|| format!("artifact lacks authenticated image admission: {root}"))?;
        verify_store_object_in(
            root,
            Sha256Digest::parse(&admitted.nar_hash)?,
            admitted.nar_size,
            &admitted.references,
            Some(&self.executable),
        )
    }
}

pub(super) fn validate_state_location(command: &NativeDeploymentCommand) -> Result<()> {
    ensure!(
        command.state_directory.is_absolute(),
        "native deployment state directory must be absolute"
    );
    if let Some(profile) = &command.profile {
        ensure!(
            profile.is_absolute() && command.state_directory == profile.join("deployment"),
            "host state directory must be the selected profile's deployment directory"
        );
    }
    Ok(())
}

pub(super) fn prepare(
    command: &NativeDeploymentCommand,
) -> Result<(Deployment, TrustedRoots, ImageCatalogDocument)> {
    validate_state_location(command)?;
    let (input, _) = aos_deployment::document::read_directory_in(
        &command.input,
        &command.nix_store,
        &CancellationToken::default(),
    )
    .context("resolving immutable native deployment input")?;
    aos_deployment::nix::store_root_and_suffix(&input)?;
    let packages: ResolvedPackages = GRAPH_LIMITS.decode(
        &read_immutable_document_in(
            &input.join("packages.json"),
            &command.nix_store,
            &CancellationToken::default(),
        )?,
        "native resolved packages",
    )?;
    let deployment = Deployment::decode(
        &read_immutable_document_in(
            &input.join("transaction.json"),
            &command.nix_store,
            &CancellationToken::default(),
        )?,
        &packages,
    )?;
    let receipt = ImageCatalogDocument {
        path: read_descriptor_in(
            &command.admission,
            &command.nix_store,
            &CancellationToken::default(),
        )?
        .0,
        digest: command.admission_sha256,
    };
    let mut admission = TrustedRoots::new(command.nix_store.clone())?;
    admission.load_retained(&command.state_directory.join("admissions"))?;
    let receipt_root = admission.add(receipt.clone())?;
    ensure!(
        deployment.inputs().contains(&receipt_root),
        "native transaction does not retain its image admission receipt"
    );
    Ok((deployment, admission, receipt))
}

fn check_root(root: &str) -> Result<()> {
    let (canonical, suffix) = aos_deployment::nix::store_root_and_suffix(Path::new(root))?;
    ensure!(
        suffix.as_os_str().is_empty() && canonical == Path::new(root),
        "admitted artifact must be a canonical store root"
    );
    Ok(())
}

pub(super) fn persist_receipt(directory: &Path, receipt: &ImageCatalogDocument) -> Result<()> {
    fs::create_dir_all(directory)?;
    ensure!(
        fs::symlink_metadata(directory)?.is_dir(),
        "admission receipt directory is not private storage"
    );
    let bytes = serde_json::to_vec(receipt)?;
    let path = directory.join(format!("{}.json", Sha256Digest::of_bytes(&bytes).hex()));
    let temporary = directory.join(format!(".receipt-{}", std::process::id()));
    fs::write(&temporary, bytes)?;
    fs::File::open(&temporary)?.sync_all()?;
    fs::rename(&temporary, path)?;
    fs::File::open(directory)?.sync_all()?;
    Ok(())
}
