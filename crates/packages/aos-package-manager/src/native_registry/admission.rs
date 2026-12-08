//! Store-root admission evidence and private profile receipt persistence.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use aos_core::Sha256Digest;
use aos_deployment::retention::{AdmittedArtifact, ArtifactAdmission};
use aos_deployment::store::verification::{
    dump_store_path_identity_in, query_reference_hashes_in, query_store_paths_in,
    verify_store_object_in,
};
use aos_module_format::graph::GRAPH_LIMITS;
use aos_registry_client::registry::{Registry, ReleaseTrustReceipt, store_path_hash};
use serde::{Deserialize, Serialize};

use super::available;

// Signed catalog NAR hashes use Nix encodings; private admission evidence uses
// canonical hex. Normalize the representation before comparing the exact bytes.
pub(super) fn catalog_nar_hash(hash: &str, artifact: &str) -> Result<Sha256Digest> {
    let encoded = aos_nar::verify::sha256_digest_hex(hash)
        .with_context(|| format!("invalid {artifact} catalog NAR hash"))?;
    Sha256Digest::parse(&format!("sha256:{encoded}"))
        .with_context(|| format!("invalid {artifact} catalog NAR digest"))
}

/// Records the NAR identity of one store root and the authority that admitted it.
///
/// Maps of this type are persisted as private profile receipts, so field names
/// are part of the on-disk format.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RootIdentity {
    pub(super) nar_hash: Sha256Digest,
    pub(super) nar_size: u64,
    pub(super) references: Vec<String>,
    pub(super) release: Option<ReleaseTrustReceipt>,
    #[serde(default)]
    pub(super) source_authority: Option<crate::native_deployment::SourceAuthorization>,
}

/// Store roots covered by an authenticated registry release or image catalog.
///
/// Roots come from signed registry catalogs, retained profile receipts, and the
/// image catalogs in [`TrustedRoots`](crate::native_deployment::TrustedRoots).
/// Admission rechecks each root's NAR identity and rejects any store root that
/// no authenticated catalog covers.
pub struct VerifiedRegistryRoots {
    pub(super) executable: PathBuf,
    pub(super) identities: BTreeMap<String, RootIdentity>,
    pub(super) image: crate::native_deployment::TrustedRoots,
    pub(super) available: BTreeMap<String, available::AvailableCatalog>,
}

impl VerifiedRegistryRoots {
    /// Returns the admitted NAR identity and original authority of `root` for a generation record.
    ///
    /// # Errors
    ///
    /// Returns an error if `root` is not covered by an admitted catalog or if
    /// dumping its NAR hash, size, or references fails.
    pub fn input_identity(
        &mut self,
        root: &str,
    ) -> Result<crate::attestation::native::InputIdentity> {
        self.admit(root)?;
        let (nar_hash, nar_size) = dump_store_path_identity_in(root, Some(&self.executable))?;
        let references = query_reference_hashes_in(root, Some(&self.executable))?;
        let image = self
            .image
            .receipt_for(root)?
            .map(|(path, digest)| crate::attestation::native::ImageCatalogRef { path, digest });
        Ok(crate::attestation::native::InputIdentity {
            store_path: root.to_owned(),
            nar_hash,
            nar_size,
            references,
            release: self
                .identities
                .get(root)
                .and_then(|identity| identity.release.clone()),
            image,
            source_authority: self
                .identities
                .get(root)
                .and_then(|identity| identity.source_authority.clone()),
        })
    }

    /// Opens a registry-backed admission checker backed by `executable` and `receipts`.
    ///
    /// # Errors
    ///
    /// Returns an error if `executable` is not an absolute path, if `receipts`
    /// has no parent directory, or if loading retained admission receipts fails.
    pub fn new(executable: PathBuf, receipts: &Path) -> Result<Self> {
        ensure!(
            executable.is_absolute(),
            "native store executable must be absolute"
        );
        let mut result = Self {
            image: crate::native_deployment::TrustedRoots::new(executable.clone())?,
            executable,
            identities: BTreeMap::new(),
            available: BTreeMap::new(),
        };
        result.image.load_retained(
            &receipts
                .parent()
                .context("admission storage has no parent")?
                .join("admissions"),
        )?;
        result.load_available(
            &receipts
                .parent()
                .context("admission storage has no parent")?
                .join("registry-available"),
        )?;
        let entries = match fs::read_dir(receipts) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(result),
            Err(error) => return Err(error.into()),
        };
        for entry in entries {
            let entry = entry?;
            ensure!(
                entry.file_type()?.is_file(),
                "native profile receipt must be a regular file"
            );
            let bytes = crate::native_deployment::read_regular_document(&entry.path())?;
            let evidence: BTreeMap<String, RootIdentity> =
                GRAPH_LIMITS.decode(&bytes, "retained registry admission")?;
            for (root, evidence) in evidence {
                result.insert(root, evidence)?;
            }
        }
        Ok(result)
    }

    pub(super) fn insert(&mut self, root: String, mut evidence: RootIdentity) -> Result<()> {
        let (canonical, suffix) = aos_deployment::nix::store_root_and_suffix(Path::new(&root))?;
        ensure!(
            canonical == Path::new(&root) && suffix.as_os_str().is_empty(),
            "admission receipt must identify a canonical root"
        );
        ensure!(evidence.nar_size > 0, "admission receipt has an empty NAR");
        if let Some(previous) = self.identities.get(&root) {
            ensure!(
                previous.nar_hash == evidence.nar_hash
                    && previous.nar_size == evidence.nar_size
                    && previous.references == evidence.references,
                "retained registry receipts disagree about an artifact"
            );
            if let (Some(original), Some(incoming)) =
                (&previous.source_authority, &evidence.source_authority)
            {
                ensure!(original == incoming, "retained source authorities disagree");
            }
            // Re-observing a realized artifact cannot erase its original authority.
            if previous.source_authority.is_some() {
                evidence.source_authority = previous.source_authority.clone();
            }
            if previous.release.is_some() {
                evidence.release = previous.release.clone();
            }
        }
        self.identities.insert(root, evidence);
        Ok(())
    }

    /// Captures an input authorized by the installed package runtime itself.
    pub(crate) fn trust_runtime_input(&mut self, root: &str) -> Result<()> {
        let (nar_hash, nar_size) = dump_store_path_identity_in(root, Some(&self.executable))?;
        let references = query_reference_hashes_in(root, Some(&self.executable))?;
        self.insert(
            root.to_owned(),
            RootIdentity {
                nar_hash,
                nar_size,
                references,
                release: None,
                source_authority: None,
            },
        )
    }

    pub(crate) fn trust_authorized_input(
        &mut self,
        root: &str,
        authority: &crate::native_deployment::SourceAuthorization,
    ) -> Result<()> {
        authority.verify_integrity()?;
        self.trust_runtime_input(root)?;
        let evidence = self
            .identities
            .get_mut(root)
            .context("authorized root evidence missing")?;
        ensure!(
            evidence
                .source_authority
                .as_ref()
                .is_none_or(|original| original == authority),
            "authorized root has a different original source proof"
        );
        evidence.source_authority = Some(authority.clone());
        Ok(())
    }

    pub(crate) fn has_source_authority(
        &self,
        root: &Path,
        authority: &crate::native_deployment::SourceAuthorization,
    ) -> bool {
        root.to_str()
            .and_then(|root| self.identities.get(root))
            .and_then(|identity| identity.source_authority.as_ref())
            == Some(authority)
    }

    pub(super) fn capture_closure(&mut self, registry: &Registry, root: &str) -> Result<()> {
        let release = registry
            .release_trust()
            .context("native envelope lacks authenticated signed-release evidence")?;
        let signed = registry.store_map();
        ensure!(
            signed.is_present(),
            "native envelope requires a signed store graph"
        );
        let reachable: BTreeSet<_> = signed
            .reachable(store_path_hash(root))
            .into_iter()
            .collect();
        for path in
            query_store_paths_in(&["--query", "--requisites"], root, Some(&self.executable))?
        {
            let hash = store_path_hash(&path);
            ensure!(
                reachable.contains(hash),
                "native artifact escaped its authenticated graph"
            );
            let record = signed
                .get(hash)
                .context("native closure member lacks signed NAR evidence")?;
            let (nar_hash, nar_size) = dump_store_path_identity_in(&path, Some(&self.executable))?;
            let references = query_reference_hashes_in(&path, Some(&self.executable))?;
            let matching = record.realisations.iter().any(|realisation| {
                let mut expected: Vec<_> = realisation
                    .deps
                    .iter()
                    .map(|edge| edge.dep_ia.clone())
                    .filter(|dependency| dependency != hash)
                    .collect();
                expected.sort();
                expected.dedup();
                realisation.nar.matches(&nar_hash.to_string(), nar_size) && expected == references
            });
            ensure!(
                matching,
                "native closure contents or references differ from the signed release"
            );
            self.insert(
                path,
                RootIdentity {
                    nar_hash,
                    nar_size,
                    references,
                    release: Some(release.clone()),
                    source_authority: None,
                },
            )?;
        }
        Ok(())
    }

    pub(crate) fn persist(&self, directory: &Path) -> Result<()> {
        fs::create_dir_all(directory)?;
        ensure!(
            fs::symlink_metadata(directory)?.is_dir(),
            "native receipts must use private profile storage"
        );
        let bytes = serde_json::to_vec(&self.identities)?;
        ensure!(
            bytes.len() <= GRAPH_LIMITS.max_bytes,
            "native registry receipt exceeds its size limit"
        );
        let path = directory.join(format!("{}.json", Sha256Digest::of_bytes(&bytes).hex()));
        let temporary = directory.join(format!(".registry-{}", std::process::id()));
        fs::write(&temporary, bytes)?;
        fs::File::open(&temporary)?.sync_all()?;
        fs::rename(&temporary, path)?;
        fs::File::open(directory)?.sync_all()?;
        self.persist_available(
            &directory
                .parent()
                .context("admission storage has no parent")?
                .join("registry-available"),
        )?;
        Ok(())
    }
}

impl ArtifactAdmission for VerifiedRegistryRoots {
    fn admit(&mut self, root: &str) -> Result<AdmittedArtifact> {
        let Some(evidence) = self.identities.get(root) else {
            return self.image.admit(root);
        };
        if let Some(authority) = &evidence.source_authority {
            authority.verify_integrity()?;
        }
        verify_store_object_in(
            root,
            evidence.nar_hash,
            evidence.nar_size,
            &evidence.references,
            Some(&self.executable),
        )
    }
}
