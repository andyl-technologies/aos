//! Streaming canonical NAR (`nix-archive-1`) identity verification for extracted image stores.
//!
//! External image finalization signs runtime kernel modules under each stage's
//! conventional module directory (`/lib/modules/<release>` or
//! `/usr/lib/modules/<release>`). Immutable Nix store objects carried in the
//! same image (`/nix/store/...` in initrds and `/usr/lib/aos/nix/store/...` in
//! the root filesystem) are bound by exact NAR hashes in `admission.json` and
//! verified at boot by `aos-package-runtime`. This module hashes extracted
//! store roots directly in pure Rust so finalization fails closed if any
//! admitted store object drifted.

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::Read as _;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Component, Path};

use anyhow::{Context as _, Result, bail, ensure};
use aos_core::Sha256Digest;
use aos_deployment_format::admission::AdmissionCatalog;
use sha2::{Digest as _, Sha256};

const NAR_MAGIC: &[u8] = b"nix-archive-1";
const ZERO_PADDING: [u8; 8] = [0; 8];
const COPY_BUFFER_BYTES: usize = 64 * 1024;

/// Streaming SHA-256 and byte-length accumulator for canonical `nix-archive-1` streams.
struct NarHasher {
    hasher: Sha256,
    bytes: u64,
}

impl NarHasher {
    fn new() -> Self {
        Self {
            hasher: Sha256::new(),
            bytes: 0,
        }
    }

    fn update(&mut self, data: &[u8]) -> Result<()> {
        self.hasher.update(data);
        self.bytes = self
            .bytes
            .checked_add(u64::try_from(data.len()).context("NAR chunk length overflow")?)
            .context("NAR byte length overflow")?;
        Ok(())
    }

    fn write_u64(&mut self, value: u64) -> Result<()> {
        self.update(&value.to_le_bytes())
    }

    fn write_padding(&mut self, length: u64) -> Result<()> {
        let remainder = usize::try_from(length % 8).context("NAR padding length overflow")?;
        if remainder != 0 {
            self.update(&ZERO_PADDING[..8 - remainder])?;
        }
        Ok(())
    }

    fn write_bytes(&mut self, data: &[u8]) -> Result<()> {
        let length = u64::try_from(data.len()).context("NAR token length overflow")?;
        self.write_u64(length)?;
        self.update(data)?;
        self.write_padding(length)
    }

    fn write_file(&mut self, path: &Path, expected_len: u64) -> Result<()> {
        self.write_u64(expected_len)?;
        let mut file =
            File::open(path).with_context(|| format!("opening store file {}", path.display()))?;
        let mut buffer = vec![0_u8; COPY_BUFFER_BYTES];
        let mut remaining = expected_len;
        while remaining > 0 {
            let chunk = usize::try_from(remaining.min(COPY_BUFFER_BYTES as u64))
                .context("NAR file chunk overflow")?;
            let read = file
                .read(&mut buffer[..chunk])
                .with_context(|| format!("reading store file {}", path.display()))?;
            ensure!(
                read > 0,
                "store file truncated while hashing NAR: {}",
                path.display()
            );
            self.update(&buffer[..read])?;
            remaining -= u64::try_from(read).context("NAR read length overflow")?;
        }
        // Reject files that grew past their recorded stat size.
        let mut extra = [0_u8; 1];
        ensure!(
            file.read(&mut extra)
                .with_context(|| format!("checking EOF on store file {}", path.display()))?
                == 0,
            "store file grew while hashing NAR: {}",
            path.display()
        );
        self.write_padding(expected_len)
    }

    fn finish(self) -> (Sha256Digest, u64) {
        let digest: [u8; 32] = self.hasher.finalize().into();
        (Sha256Digest::from_bytes(digest), self.bytes)
    }
}

/// Computes the canonical `nix-archive-1` SHA-256 digest and byte size of `path`.
///
/// Symbolic links are serialized verbatim without being followed, and directory
/// entries are visited in raw byte lexicographic order to match `nix-store --dump`.
///
/// # Errors
///
/// Returns an error if any filesystem metadata or read operation fails, if a
/// regular file changes size during streaming, or if a special file is encountered.
pub(crate) fn nar_identity_of_path(path: &Path) -> Result<(Sha256Digest, u64)> {
    let mut hasher = NarHasher::new();
    hasher.write_bytes(NAR_MAGIC)?;
    hash_node(&mut hasher, path)?;
    Ok(hasher.finish())
}

fn hash_node(hasher: &mut NarHasher, path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("inspecting store entry {}", path.display()))?;
    let file_type = metadata.file_type();

    hasher.write_bytes(b"(")?;
    hasher.write_bytes(b"type")?;

    if file_type.is_file() {
        hasher.write_bytes(b"regular")?;
        // Match Nix's `src/libutil/archive.cc` (`st.st_mode & S_IXUSR`).
        if (metadata.permissions().mode() & 0o100) != 0 {
            hasher.write_bytes(b"executable")?;
            hasher.write_bytes(b"")?;
        }
        hasher.write_bytes(b"contents")?;
        hasher.write_file(path, metadata.len())?;
    } else if file_type.is_symlink() {
        hasher.write_bytes(b"symlink")?;
        hasher.write_bytes(b"target")?;
        let target = fs::read_link(path)
            .with_context(|| format!("reading store symlink {}", path.display()))?;
        hasher.write_bytes(target.as_os_str().as_bytes())?;
    } else if file_type.is_dir() {
        hasher.write_bytes(b"directory")?;
        let mut children = fs::read_dir(path)
            .with_context(|| format!("reading store directory {}", path.display()))?
            .map(|entry| entry.map(|entry| entry.file_name()))
            .collect::<std::io::Result<Vec<OsString>>>()?;
        children.sort_by(|left, right| left.as_bytes().cmp(right.as_bytes()));
        for name in children {
            hasher.write_bytes(b"entry")?;
            hasher.write_bytes(b"(")?;
            hasher.write_bytes(b"name")?;
            hasher.write_bytes(name.as_bytes())?;
            hasher.write_bytes(b"node")?;
            hash_node(hasher, &path.join(&name))?;
            hasher.write_bytes(b")")?;
        }
    } else {
        bail!(
            "unsupported special file inside store object: {}",
            path.display()
        );
    }

    hasher.write_bytes(b")")
}

/// Verifies every store root in an authenticated `admission.json` catalog against
/// its extracted directory in `tree.join(store_relative)`.
///
/// # Errors
///
/// Returns an error if the admission document fails digest or schema validation,
/// if any admitted store root is absent from the extracted image store, or if
/// any store root's NAR digest or byte size differs from its admitted identity.
pub(crate) fn verify_stage_admitted_store_roots(
    stage: &str,
    admission_bytes: &[u8],
    admission_digest: Sha256Digest,
    tree: &Path,
    store_relative: &Path,
) -> Result<usize> {
    ensure!(
        store_relative
            .components()
            .all(|component| matches!(component, Component::Normal(_)))
            && !store_relative.as_os_str().is_empty(),
        "backing store path must be a normalized relative directory"
    );

    // Ensure no ancestor of the backing store is a symlink escaping `tree`.
    let mut store_dir = tree.to_path_buf();
    for component in store_relative.components() {
        store_dir.push(component);
        let metadata = fs::symlink_metadata(&store_dir).with_context(|| {
            format!(
                "inspecting {stage} backing store component {}",
                store_dir.display()
            )
        })?;
        ensure!(
            metadata.file_type().is_dir(),
            "{stage} backing store component is not a real directory: {}",
            store_dir.display()
        );
    }

    let catalog = AdmissionCatalog::decode(admission_bytes, admission_digest)
        .with_context(|| format!("decoding {stage} admission catalog"))?;

    for record in catalog.roots().values() {
        let basename = record
            .store_path
            .strip_prefix("/nix/store/")
            .with_context(|| {
                format!(
                    "admitted store path lacks /nix/store/ prefix: {}",
                    record.store_path
                )
            })?;
        ensure!(
            !basename.is_empty() && !basename.contains('/'),
            "admitted store path is not a single store root: {}",
            record.store_path
        );

        let realized = store_dir.join(basename);
        ensure!(
            fs::symlink_metadata(&realized).is_ok(),
            "finalized {stage} image is missing admitted store object {}",
            record.store_path
        );

        let expected_hash = Sha256Digest::parse(&record.nar_hash)?;
        let (observed_hash, observed_size) = nar_identity_of_path(&realized)
            .with_context(|| format!("hashing {stage} store object {}", record.store_path))?;

        ensure!(
            observed_hash == expected_hash,
            "finalized {stage} store object {} NAR mismatch: expected {expected_hash}, observed {observed_hash}",
            record.store_path
        );
        ensure!(
            observed_size == record.nar_size,
            "finalized {stage} store object {} NAR size mismatch: expected {}, observed {observed_size}",
            record.store_path,
            record.nar_size
        );
    }

    Ok(catalog.roots().len())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use serde_json::json;

    use super::*;

    fn encode_nar_str(out: &mut Vec<u8>, bytes: &[u8]) {
        out.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
        out.extend_from_slice(bytes);
        let rem = bytes.len() % 8;
        if rem != 0 {
            out.extend_from_slice(&ZERO_PADDING[..8 - rem]);
        }
    }

    #[test]
    fn hashes_regular_executable_symlink_and_directory_in_canonical_nar_order() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let root = temporary.path().join("object");
        fs::create_dir(&root)?;
        fs::write(root.join("b.txt"), b"hello")?;
        fs::set_permissions(root.join("b.txt"), fs::Permissions::from_mode(0o444))?;
        fs::write(root.join("a.sh"), b"#!/bin/sh\n")?;
        fs::set_permissions(root.join("a.sh"), fs::Permissions::from_mode(0o555))?;
        symlink("b.txt", root.join("c.link"))?;

        let (observed_hash, observed_size) = nar_identity_of_path(&root)?;

        // Construct the exact reference `nix-archive-1` stream independently.
        let mut expected = Vec::new();
        for token in [
            b"nix-archive-1".as_slice(),
            b"(",
            b"type",
            b"directory",
            b"entry",
            b"(",
            b"name",
            b"a.sh",
            b"node",
            b"(",
            b"type",
            b"regular",
            b"executable",
            b"",
            b"contents",
            b"#!/bin/sh\n",
            b")",
            b")",
            b"entry",
            b"(",
            b"name",
            b"b.txt",
            b"node",
            b"(",
            b"type",
            b"regular",
            b"contents",
            b"hello",
            b")",
            b")",
            b"entry",
            b"(",
            b"name",
            b"c.link",
            b"node",
            b"(",
            b"type",
            b"symlink",
            b"target",
            b"b.txt",
            b")",
            b")",
            b")",
        ] {
            encode_nar_str(&mut expected, token);
        }

        assert_eq!(observed_size, expected.len() as u64);
        assert_eq!(observed_hash, Sha256Digest::of_bytes(&expected));
        Ok(())
    }

    #[test]
    fn stage_verification_detects_mutated_store_object() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let tree = temporary.path().join("initrd");
        let object_name = "00000000000000000000000000000000-linux-7.2.3";
        let module = tree
            .join("nix/store")
            .join(object_name)
            .join("lib/modules/7.2.3/gve.ko");
        fs::create_dir_all(module.parent().context("module lacks parent")?)?;
        fs::write(&module, b"unsigned module payload")?;

        let (nar_hash, nar_size) = nar_identity_of_path(&tree.join("nix/store").join(object_name))?;
        let admission = serde_json::to_vec(&json!({
            "schema": "aos.package.admission",
            "roots": [{
                "storePath": format!("/nix/store/{object_name}"),
                "narHash": nar_hash.to_string(),
                "narSize": nar_size,
                "references": []
            }]
        }))?;
        let digest = Sha256Digest::of_bytes(&admission);

        assert_eq!(
            verify_stage_admitted_store_roots(
                "initrd",
                &admission,
                digest,
                &tree,
                Path::new("nix/store"),
            )?,
            1
        );

        // Appending a module signature directly inside the Nix store must fail closed.
        fs::write(
            &module,
            b"unsigned module payload~Module signature appended~\n",
        )?;
        let error = verify_stage_admitted_store_roots(
            "initrd",
            &admission,
            digest,
            &tree,
            Path::new("nix/store"),
        )
        .expect_err("mutated Nix store object must fail NAR verification");
        assert!(error.to_string().contains("NAR mismatch"));
        Ok(())
    }
}
