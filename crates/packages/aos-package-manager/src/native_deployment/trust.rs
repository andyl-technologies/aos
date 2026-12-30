//! Image admission catalogs, retained receipts, and store-root verification.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use aos_activation::adapter::CancellationToken;
use aos_core::Sha256Digest;
use aos_deployment::document::{read_descriptor_in, read_immutable_document_in};
use aos_deployment::retention::{AdmittedArtifact, ArtifactAdmission};
use aos_deployment::store::verification::{
    StoreObjectSpec, admitted_artifact_for, verify_store_object_in, verify_store_objects_in,
};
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
/// Every other root is rejected. Verified roots are memoized for the lifetime
/// of this `TrustedRoots` instance so shared dependencies across evaluation,
/// observer projection, and retention are verified once per invocation.
pub(crate) struct TrustedRoots {
    executable: PathBuf,
    roots: BTreeMap<String, AdmittedRoot>,
    receipts: BTreeMap<String, ImageCatalogDocument>,
    verified_roots: BTreeSet<String>,
    verified_receipts: BTreeSet<String>,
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
            verified_roots: BTreeSet::new(),
            verified_receipts: BTreeSet::new(),
        })
    }

    pub(crate) fn admitted_record(&self, root: &str) -> Option<&AdmittedRoot> {
        self.roots.get(root)
    }

    /// Transfers verified-root memoization from another `TrustedRoots` bound to
    /// the exact same store executable and agreeing catalog records.
    pub(crate) fn inherit_verified_from(&mut self, prior: &Self) {
        if self.executable != prior.executable {
            return;
        }
        for root in &prior.verified_roots {
            if let (Some(ours), Some(theirs)) = (self.roots.get(root), prior.roots.get(root))
                && ours == theirs
            {
                self.verified_roots.insert(root.clone());
            }
        }
        for root in &prior.verified_receipts {
            if let (Some(ours), Some(theirs)) = (self.receipts.get(root), prior.receipts.get(root))
                && ours.path == theirs.path
                && ours.digest == theirs.digest
            {
                self.verified_receipts.insert(root.clone());
            }
        }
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
            if self.verified_receipts.contains(root) {
                return Ok(AdmittedArtifact::authenticated());
            }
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
            self.verified_receipts.insert(root.to_owned());
            return Ok(AdmittedArtifact::authenticated());
        }
        if self.verified_roots.contains(root) {
            return admitted_artifact_for(root, Some(&self.executable));
        }
        let admitted = self
            .roots
            .get(root)
            .with_context(|| format!("artifact lacks authenticated image admission: {root}"))?;
        let artifact = verify_store_object_in(
            root,
            Sha256Digest::parse(&admitted.nar_hash)?,
            admitted.nar_size,
            &admitted.references,
            Some(&self.executable),
        )?;
        self.verified_roots.insert(root.to_owned());
        Ok(artifact)
    }

    fn admit_batch(&mut self, roots: &[&str]) -> Result<Vec<AdmittedArtifact>> {
        for root in roots {
            check_root(root)?;
        }

        // First verify any unverified receipt roots and collect unique
        // unverified catalog roots for parallel batch verification.
        let mut pending_roots: Vec<(&str, Sha256Digest, u64, &[String])> = Vec::new();
        let mut seen_pending = BTreeSet::new();
        let mut receipt_indices = BTreeSet::new();

        for (index, root) in roots.iter().enumerate() {
            if let Some(receipt) = self.receipts.get(*root) {
                if !self.verified_receipts.contains(*root) {
                    let bytes = read_immutable_document_in(
                        &receipt.path,
                        &self.executable,
                        &CancellationToken::default(),
                    )?;
                    ensure!(
                        Sha256Digest::of_bytes(&bytes) == receipt.digest,
                        "retained image receipt changed"
                    );
                    self.verified_receipts.insert((*root).to_owned());
                }
                receipt_indices.insert(index);
                continue;
            }
            if self.verified_roots.contains(*root) {
                continue;
            }
            let admitted = self
                .roots
                .get(*root)
                .with_context(|| format!("artifact lacks authenticated image admission: {root}"))?;
            if seen_pending.insert(*root) {
                pending_roots.push((
                    *root,
                    Sha256Digest::parse(&admitted.nar_hash)?,
                    admitted.nar_size,
                    admitted.references.as_slice(),
                ));
            }
        }

        if !pending_roots.is_empty() {
            let specs: Vec<StoreObjectSpec<'_>> = pending_roots
                .iter()
                .map(
                    |(store_path, expected_hash, expected_size, expected_references)| {
                        StoreObjectSpec {
                            store_path,
                            expected_hash: *expected_hash,
                            expected_size: *expected_size,
                            expected_references,
                        }
                    },
                )
                .collect();
            verify_store_objects_in(&specs, Some(&self.executable))?;
            for (root, _, _, _) in pending_roots {
                self.verified_roots.insert(root.to_owned());
            }
        }

        let mut proofs = Vec::with_capacity(roots.len());
        for (index, root) in roots.iter().enumerate() {
            if receipt_indices.contains(&index) {
                proofs.push(AdmittedArtifact::authenticated());
            } else {
                proofs.push(admitted_artifact_for(root, Some(&self.executable))?);
            }
        }
        Ok(proofs)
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
    aos_fs::write_atomic(&path, &bytes, aos_fs::AtomicWriteOptions::new().mode(0o600))?;
    Ok(())
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test failures are intentional panic signals"
)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    const TRUST_CHILD_MARKER: &str = "AOS_TRUSTED_ROOTS_TEST_CHILD";

    #[test]
    fn trusted_roots_memoizes_batch_admitted_roots_and_rejects_unadmitted_or_mutated() {
        if std::env::var_os(TRUST_CHILD_MARKER).is_none() {
            let store = tempfile::tempdir().unwrap();
            let output = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "native_deployment::trust::tests::trusted_roots_memoizes_batch_admitted_roots_and_rejects_unadmitted_or_mutated",
                    "--nocapture",
                ])
                .env(TRUST_CHILD_MARKER, store.path())
                .env(
                    "AOS_NIX_EVAL_STORE",
                    format!("local?root={}", store.path().display()),
                )
                .env_remove("AOS_TEST_ABILITY_NIX_STORE_DIR")
                .env_remove("AOS_TEST_ABILITY_NIX_STATE_DIR")
                .env_remove("AOS_TEST_ABILITY_NIX_LOG_DIR")
                .env_remove("AOS_TEST_ABILITY_NIX_REMOTE")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "trusted roots child failed:\n{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
            return;
        }

        let executable = std::env::var_os("AOS_NIX_STORE")
            .map(PathBuf::from)
            .or_else(|| {
                std::env::split_paths(&std::env::var_os("PATH")?)
                    .filter(|directory| directory.starts_with("/nix/store"))
                    .map(|directory| directory.join("nix-store"))
                    .find(|candidate| candidate.is_file())
            })
            .expect("source-built AOS Nix must be available");

        let source = tempfile::tempdir().unwrap();
        let mut admitted_records = Vec::new();
        for index in 0..4 {
            let file = source.path().join(format!("item-{index}"));
            std::fs::write(&file, format!("payload-{index}\n")).unwrap();
            let output = aos_deployment::store::verification::live_store_command(Some(&executable))
                .unwrap()
                .args(["--add-fixed", "sha256"])
                .arg(&file)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let root = String::from_utf8(output.stdout).unwrap().trim().to_string();
            let (hash, size) = aos_deployment::store::verification::dump_store_path_identity_in(
                &root,
                Some(&executable),
            )
            .unwrap();
            admitted_records.push(AdmittedRoot {
                store_path: root,
                nar_hash: hash.to_string(),
                nar_size: size,
                references: Vec::new(),
            });
        }

        let mut trusted = TrustedRoots::new(executable.clone()).unwrap();
        for record in &admitted_records {
            trusted
                .roots
                .insert(record.store_path.clone(), record.clone());
        }

        let batch: Vec<&str> = admitted_records
            .iter()
            .map(|r| r.store_path.as_str())
            .collect();
        let proofs = trusted.admit_batch(&batch).unwrap();
        assert_eq!(proofs.len(), batch.len());
        assert_eq!(trusted.verified_roots.len(), batch.len());

        // Subsequent single and batch admissions hit the in-instance memoization cache.
        for root in &batch {
            trusted.admit(root).unwrap();
        }
        assert_eq!(trusted.admit_batch(&batch).unwrap().len(), batch.len());

        // Unadmitted canonical store roots remain rejected fail-closed.
        let unknown = format!("/nix/store/{}-unadmitted", "0".repeat(32));
        let err = trusted
            .admit(&unknown)
            .expect_err("unadmitted root must be rejected");
        assert!(
            err.to_string()
                .contains("lacks authenticated image admission")
        );

        // Mutating an object on disk is caught by a fresh TrustedRoots instance.
        let private_root = PathBuf::from(std::env::var_os(TRUST_CHILD_MARKER).unwrap());
        let physical = private_root.join(admitted_records[0].store_path.trim_start_matches('/'));
        std::fs::set_permissions(&physical, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(&physical, b"tampered-payload\n").unwrap();

        let mut fresh = TrustedRoots::new(executable).unwrap();
        for record in &admitted_records {
            fresh
                .roots
                .insert(record.store_path.clone(), record.clone());
        }
        let err = fresh
            .admit_batch(&batch)
            .expect_err("fresh TrustedRoots must detect physical tampering");
        assert!(err.to_string().contains("NAR mismatch"), "{err:#}");
    }
}
