//! Optimized release packs shared by every registry release adapter.

use std::fs::{self, File};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use aos_cli_ui::output::Printer;

use crate::registry::{objectstore, pack};
use crate::registry_ops::release_commit;

/// Immutable pack artifacts generated for one signed registry release.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RegistryReleaseArtifacts {
    /// Primary (first sorted) full pack for a major or minor anchor.
    pub full_pack: Option<String>,
    /// All full packs for a major or minor anchor in sorted order.
    pub full_packs: Vec<String>,
    /// Compressed thin deltas from all supported predecessor releases.
    pub deltas: Vec<String>,
}

/// Generate the pack artifacts for a release under
/// `.git/releases/<version>/`.
///
/// Major and minor releases get one or more bounded, self-contained full packs,
/// recorded in `info/packs` for dumb-HTTP fetchers. Every release also gets a
/// zstd-compressed thin delta from each prior release selected by the
/// delta scheme, so consumers on a supported base version can fetch a
/// compact incremental pack instead of the full history.
pub(crate) async fn write_release_artifacts(
    dir: &Path,
    published_before: &[semver::Version],
    version: &semver::Version,
    resume: bool,
    printer: &Printer,
) -> Result<RegistryReleaseArtifacts> {
    let dir_owned = dir.to_path_buf();
    let version_owned = version.clone();
    let (commit, git_dir) = tokio::task::spawn_blocking(move || -> Result<_> {
        let commit = release_commit(&dir_owned, &version_owned)?;
        let git_dir = objectstore::repo_git_dir(&dir_owned)?;
        Ok((commit, git_dir))
    })
    .await
    .context("release metadata resolution task panicked")??;

    let release_objects = git_dir
        .join("releases")
        .join(objectstore::release_object_dir(version));
    let pack_dir = release_objects.join("pack");
    let info_dir = release_objects.join("info");
    tokio::fs::create_dir_all(&pack_dir)
        .await
        .with_context(|| format!("creating {}", pack_dir.display()))?;
    tokio::fs::create_dir_all(&info_dir)
        .await
        .with_context(|| format!("creating {}", info_dir.display()))?;

    let full_packs = match pack::release_kind(version) {
        pack::ReleaseKind::Major | pack::ReleaseKind::Minor => {
            write_full_pack_artifacts(dir, &commit, &pack_dir, resume, printer).await?
        }
        pack::ReleaseKind::Patch => Vec::new(),
    };
    let full_pack = full_packs.first().cloned();

    if !full_packs.is_empty() {
        let packs_path = info_dir.join("packs");
        let listing = full_packs
            .iter()
            .map(|name| format!("P {name}\n"))
            .collect::<String>();
        crate::fs_io::write_atomic_async(
            &packs_path,
            listing.into_bytes(),
            aos_fs::AtomicWriteOptions::new().mode(0o644),
        )
        .await
        .with_context(|| format!("writing {}", packs_path.display()))?;
    }

    let mut deltas = Vec::new();
    for base in pack::scheme_deltas(version, published_before) {
        let base_dir = dir.to_path_buf();
        let base_version = base.clone();
        let base_commit =
            tokio::task::spawn_blocking(move || release_commit(&base_dir, &base_version))
                .await
                .context("delta base resolution task panicked")??;
        deltas.push(
            write_delta_artifact(
                dir,
                &base,
                &base_commit,
                &commit,
                &pack_dir,
                resume,
                printer,
            )
            .await?,
        );
    }

    Ok(RegistryReleaseArtifacts {
        full_pack,
        full_packs,
        deltas,
    })
}

/// Generate (or, with `resume`, reuse) the bounded full `pack-*.pack` set for a
/// release commit, staging them in a tempdir before installing each `.idx` and
/// `.pack` into place.
async fn write_full_pack_artifacts(
    dir: &Path,
    commit: &str,
    pack_dir: &Path,
    resume: bool,
    printer: &Printer,
) -> Result<Vec<String>> {
    let existing = existing_full_packs_async(pack_dir.to_path_buf()).await?;
    if !existing.is_empty() {
        if resume {
            for pack_name in &existing {
                let idx = pack_dir.join(pack_name.trim_end_matches(".pack").to_string() + ".idx");
                if !tokio::fs::try_exists(&idx).await? {
                    bail!(
                        "full pack {pack_name} exists but its index {} is missing; rerun without --resume to regenerate it",
                        idx.display()
                    );
                }
            }
            printer.info(&format!(
                "Full pack(s) {} already exist; resuming.",
                existing.join(", ")
            ));
            return Ok(existing);
        }
        bail!(
            "full pack(s) {} already exist; pass --resume to reuse them",
            existing.join(", ")
        );
    }

    let (private_staging, tmp) =
        create_artifact_staging_dir(dir, ".tmp-full-pack-", pack_dir, "full-pack").await?;
    let pack_paths = pack::full_packs(dir, commit, tmp.path()).await?;
    if pack_paths.is_empty() {
        bail!("full-pack generation produced no packs");
    }

    let mut pack_names = Vec::with_capacity(pack_paths.len());
    for pack_path in pack_paths {
        let pack_name = file_name_string(&pack_path)?;
        let idx_path = pack_path.with_extension("idx");
        if !tokio::fs::try_exists(&idx_path).await? {
            bail!("full pack index was not generated: {}", idx_path.display());
        }
        let idx_name = file_name_string(&idx_path)?;
        install_immutable_async(idx_path, pack_dir.join(idx_name), private_staging.clone()).await?;
        install_immutable_async(
            pack_path,
            pack_dir.join(&pack_name),
            private_staging.clone(),
        )
        .await?;
        printer.success(&format!("Generated full pack {pack_name}."));
        pack_names.push(pack_name);
    }
    pack_names.sort();
    Ok(pack_names)
}

/// Generate (or, with `resume`, reuse) the `delta-<base>.pack.zst` thin
/// pack carrying the objects needed to go from `base_commit` to
/// `target_commit`.
async fn write_delta_artifact(
    dir: &Path,
    base: &semver::Version,
    base_commit: &str,
    target_commit: &str,
    pack_dir: &Path,
    resume: bool,
    printer: &Printer,
) -> Result<String> {
    let artifact_name = format!("delta-{base}.pack.zst");
    let dest = pack_dir.join(&artifact_name);
    if tokio::fs::try_exists(&dest).await? {
        if resume {
            printer.info(&format!(
                "Delta pack {artifact_name} already exists; resuming."
            ));
            return Ok(artifact_name);
        }
        bail!("delta pack {artifact_name} already exists; pass --resume to reuse it");
    }

    let (private_staging, tmp) =
        create_artifact_staging_dir(dir, ".tmp-delta-pack-", pack_dir, "delta-pack").await?;
    let delta = pack::thin_delta(dir, base_commit, target_commit, base, tmp.path()).await?;
    let compressed = pack::zstd_compress(&delta, None).await?;
    install_immutable_async(compressed, dest, private_staging).await?;
    printer.success(&format!("Generated delta pack {artifact_name}."));
    Ok(artifact_name)
}

async fn existing_full_packs_async(pack_dir: PathBuf) -> Result<Vec<String>> {
    tokio::task::spawn_blocking(move || existing_full_packs(&pack_dir))
        .await
        .context("full-pack scan task panicked")?
}

async fn create_artifact_staging_dir(
    dir: &Path,
    prefix: &'static str,
    pack_dir: &Path,
    label: &'static str,
) -> Result<(PathBuf, tempfile::TempDir)> {
    let dir_owned = dir.to_path_buf();
    let pack_dir_owned = pack_dir.to_path_buf();
    tokio::task::spawn_blocking(move || -> Result<_> {
        let private_staging = objectstore::repo_git_dir(&dir_owned)?.join("apr/release-artifacts");
        fs::create_dir_all(&private_staging)?;
        let tmp = tempfile::Builder::new()
            .prefix(prefix)
            .tempdir_in(&private_staging)
            .with_context(|| format!("creating {label} tempdir in {}", pack_dir_owned.display()))?;
        Ok((private_staging, tmp))
    })
    .await
    .context("release artifact staging directory task panicked")?
}

async fn install_immutable_async(
    source: PathBuf,
    destination: PathBuf,
    staging: PathBuf,
) -> Result<()> {
    tokio::task::spawn_blocking(move || install_immutable(&source, &destination, &staging))
        .await
        .context("release artifact install task panicked")?
}

/// Find already-generated full packs in `pack_dir`, returned in sorted order.
fn existing_full_packs(pack_dir: &Path) -> Result<Vec<String>> {
    if !pack_dir.exists() {
        return Ok(Vec::new());
    }
    let mut packs = Vec::new();
    for entry in
        fs::read_dir(pack_dir).with_context(|| format!("reading {}", pack_dir.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        if name.starts_with("pack-") && name.ends_with(".pack") {
            packs.push(name.to_string());
        }
    }
    packs.sort();
    Ok(packs)
}

fn file_name_string(path: &Path) -> Result<String> {
    path.file_name()
        .and_then(|name| name.to_str())
        .map(ToString::to_string)
        .ok_or_else(|| anyhow::anyhow!("path has no UTF-8 filename: {}", path.display()))
}

fn install_immutable(source: &Path, destination: &Path, staging: &Path) -> Result<()> {
    if destination.exists() {
        if super::sha256_file(source)? != super::sha256_file(destination)? {
            bail!(
                "release artifact already exists with different bytes: {}",
                destination.display()
            );
        }
        return Ok(());
    }
    let mut staged = aos_fs::StagedFile::new_in(
        staging,
        destination,
        aos_fs::AtomicWriteOptions::new().mode(0o644),
    )?;
    let mut reader = File::open(source)?;
    std::io::copy(&mut reader, staged.as_file_mut())?;
    staged.persist(
        aos_fs::OverwritePolicy::FailIfExists,
        aos_fs::Durability::Full,
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn existing_full_packs_returns_sorted_pack_filenames_only() {
        let dir = tempfile::tempdir().unwrap();
        let pack_dir = dir.path();
        fs::write(pack_dir.join("pack-bbbb.pack"), b"b").unwrap();
        fs::write(pack_dir.join("pack-bbbb.idx"), b"b-idx").unwrap();
        fs::write(pack_dir.join("pack-aaaa.pack"), b"a").unwrap();
        fs::write(pack_dir.join("pack-aaaa.idx"), b"a-idx").unwrap();
        fs::write(pack_dir.join("delta-1.0.0.pack.zst"), b"delta").unwrap();

        let packs = existing_full_packs(pack_dir).unwrap();
        assert_eq!(packs, vec!["pack-aaaa.pack", "pack-bbbb.pack"]);
    }

    #[tokio::test]
    async fn write_full_pack_artifacts_resume_validates_all_existing_pack_indexes() {
        let dir = tempfile::tempdir().unwrap();
        let pack_dir = dir.path().join("pack");
        fs::create_dir_all(&pack_dir).unwrap();
        fs::write(pack_dir.join("pack-bbbb.pack"), b"b").unwrap();
        fs::write(pack_dir.join("pack-bbbb.idx"), b"b-idx").unwrap();
        fs::write(pack_dir.join("pack-aaaa.pack"), b"a").unwrap();
        fs::write(pack_dir.join("pack-aaaa.idx"), b"a-idx").unwrap();

        let printer = Printer::new(1, false, false);
        let resumed = write_full_pack_artifacts(dir.path(), "HEAD", &pack_dir, true, &printer)
            .await
            .unwrap();
        assert_eq!(resumed, vec!["pack-aaaa.pack", "pack-bbbb.pack"]);

        let err = write_full_pack_artifacts(dir.path(), "HEAD", &pack_dir, false, &printer)
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("pass --resume"), "{err:#}");

        fs::remove_file(pack_dir.join("pack-bbbb.idx")).unwrap();
        let missing_idx_err =
            write_full_pack_artifacts(dir.path(), "HEAD", &pack_dir, true, &printer)
                .await
                .unwrap_err();
        assert!(
            format!("{missing_idx_err:#}").contains("is missing"),
            "{missing_idx_err:#}"
        );
    }
}
