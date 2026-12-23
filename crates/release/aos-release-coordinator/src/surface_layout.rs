//! Mapping of a captured release bundle into the consumer-facing machine surface layout.
//!
//! A bundle groups its members by producer (`registry/`, `cache/`, `packages/`,
//! `images/`, ...); consumers read a machine surface rooted at the registry.
//! The surface layout is derived from the signed manifest's artifact records:
//!
//! ```text
//! bundle member                          surface path
//! release-plan.json                      (control input, not published)
//! registry/<p>                           <p>
//! cache/nix-cache-info                   nix-cache-info
//! cache/narinfo/<h>.narinfo  (narinfo)   <h>.narinfo
//! NAR authenticated by a narinfo         the narinfo's URL (nar/<file-hash>.nar[.zst|.xz])
//! any other artifact at <p>              releases/<tuf role>/<version>/<p>
//! signed manifest envelope               releases/<tuf role>/<version>/release-manifest.json
//! ```
//!
//! Package, source, and closure NARs are published once at the URL their
//! signed narinfo names, so Nix substituters and qualification executors read
//! the same object. Several bundle members may project to one surface path
//! only when their bytes are identical (one store path planned under several
//! artifact ids).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use aos_release_format::artifact::{ArtifactKind, ArtifactRecord, ArtifactRelation, BundlePath};
use aos_release_format::manifest::ReleaseManifestV1;
use aos_release_format::tuf::TufRole;
use aos_release_format::verify::CapturedFile;

use crate::capture;

/// Bundle member that stays a control input and is never published.
const PLAN_MEMBER: &str = "release-plan.json";

/// Upper bound on one narinfo read while deriving NAR surface paths.
const MAX_NARINFO_BYTES: usize = 1024 * 1024;

/// Chunk size used when streaming byte-equality checks between overlay and
/// projected surface files.
const COMPARE_CHUNK_BYTES: usize = 64 * 1024;

/// One bundle member placed at its surface path.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProjectedObject {
    /// Bundle-relative source path.
    pub bundle_path: String,
    /// Surface-relative destination path.
    pub surface_path: String,
}

/// Complete bundle-to-surface mapping of one release.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SurfaceLayout {
    /// Every published member, one entry per distinct surface path.
    pub objects: Vec<ProjectedObject>,
    /// Surface path of each artifact id, including duplicates.
    pub by_artifact: BTreeMap<String, String>,
    /// Surface path of the signed manifest envelope.
    pub manifest_path: String,
}

/// A composed surface whose additions were verified independently.
///
/// `step publish --surface` admits only the exact verified additions (TUF
/// metadata, public manifest, release record); every other overlay file must
/// carry the bytes the projection already places at that path.
pub struct Overlay<'a> {
    /// Root of the composed surface tree.
    pub root: &'a Path,
    /// Exact identities of the verified additions.
    pub additions: &'a [CapturedFile],
}

/// A materialized surface tree that lives as long as this value.
pub struct ProjectedSurface {
    _temporary: tempfile::TempDir,
    root: PathBuf,
}

impl ProjectedSurface {
    /// Returns the surface root directory.
    pub fn root(&self) -> &Path {
        &self.root
    }
}

/// Returns the public path of a release's signed manifest envelope.
pub fn manifest_path(manifest: &ReleaseManifestV1) -> String {
    format!("{}/release-manifest.json", release_prefix(manifest))
}

fn release_prefix(manifest: &ReleaseManifestV1) -> String {
    format!(
        "releases/{}/{}",
        TufRole::for_release(manifest.release_class).as_str(),
        manifest.version
    )
}

/// Derives the surface layout from the manifest and the bundle's narinfo bytes.
///
/// # Errors
/// Returns an error for a narinfo that is unreadable or names a NAR whose
/// identity differs from the artifact it authenticates, a NAR without its
/// narinfo, or two different objects mapped to one surface path.
pub fn plan_surface_layout(bundle: &Path, manifest: &ReleaseManifestV1) -> Result<SurfaceLayout> {
    let narinfo_urls = narinfo_urls(bundle, manifest)?;
    let by_id: BTreeMap<&str, &ArtifactRecord> = manifest
        .artifacts
        .iter()
        .map(|artifact| (artifact.id.as_str(), artifact))
        .collect();
    let prefix = release_prefix(manifest);
    let manifest_path = manifest_path(manifest);

    let mut by_artifact = BTreeMap::new();
    let mut by_surface: BTreeMap<String, &ArtifactRecord> = BTreeMap::new();
    let mut objects = Vec::new();
    for artifact in &manifest.artifacts {
        let Some(surface_path) = surface_path(artifact, &by_id, &narinfo_urls, &prefix)? else {
            continue;
        };
        BundlePath::parse(surface_path.clone())?;
        if surface_path == manifest_path {
            bail!(
                "release artifact {} collides with the manifest path",
                artifact.id
            );
        }
        by_artifact.insert(artifact.id.clone(), surface_path.clone());
        match by_surface.get(&surface_path) {
            Some(existing)
                if existing.sha256 == artifact.sha256
                    && existing.size_bytes == artifact.size_bytes => {}
            Some(existing) => bail!(
                "artifacts {} and {} project different bytes to {surface_path}",
                existing.id,
                artifact.id
            ),
            None => {
                by_surface.insert(surface_path.clone(), artifact);
                objects.push(ProjectedObject {
                    bundle_path: artifact.path.as_str().to_owned(),
                    surface_path,
                });
            }
        }
    }
    objects.sort_by(|left, right| left.surface_path.cmp(&right.surface_path));
    Ok(SurfaceLayout {
        objects,
        by_artifact,
        manifest_path,
    })
}

/// Maps one artifact record to its surface path; `None` for control inputs.
fn surface_path(
    artifact: &ArtifactRecord,
    by_id: &BTreeMap<&str, &ArtifactRecord>,
    narinfo_urls: &BTreeMap<&str, NarLocation>,
    prefix: &str,
) -> Result<Option<String>> {
    let path = artifact.path.as_str();
    if path == PLAN_MEMBER {
        return Ok(None);
    }
    if let Some(rest) = path.strip_prefix("registry/") {
        return Ok(Some(rest.to_owned()));
    }
    if path == "cache/nix-cache-info" {
        return Ok(Some("nix-cache-info".to_owned()));
    }
    if artifact.kind == ArtifactKind::NarInfo {
        let name = path
            .strip_prefix("cache/narinfo/")
            .filter(|name| name.ends_with(".narinfo") && !name.contains('/'))
            .with_context(|| format!("narinfo {} is outside cache/narinfo/", artifact.id))?;
        return Ok(Some(name.to_owned()));
    }
    let authenticating = artifact
        .relationships
        .iter()
        .filter(|relationship| relationship.relation == ArtifactRelation::AuthenticatedBy)
        .filter(|relationship| {
            by_id
                .get(relationship.target.as_str())
                .is_some_and(|target| target.kind == ArtifactKind::NarInfo)
        })
        .map(|relationship| relationship.target.as_str())
        .collect::<Vec<_>>();
    match authenticating.as_slice() {
        [] => Ok(Some(format!("{prefix}/{path}"))),
        [narinfo] => {
            let location = narinfo_urls
                .get(narinfo)
                .with_context(|| format!("narinfo {narinfo} was not read"))?;
            if location.sha256 != artifact.sha256.hex() || location.size != artifact.size_bytes {
                bail!(
                    "NAR {} differs from the FileHash/FileSize of narinfo {narinfo}",
                    artifact.id
                );
            }
            Ok(Some(location.url.clone()))
        }
        _ => bail!(
            "NAR {} is authenticated by more than one narinfo",
            artifact.id
        ),
    }
}

/// Public location and compressed identity named by one narinfo.
struct NarLocation {
    url: String,
    sha256: String,
    size: u64,
}

/// Reads every narinfo member in parallel and returns the NAR location it names.
fn narinfo_urls<'a>(
    bundle: &Path,
    manifest: &'a ReleaseManifestV1,
) -> Result<BTreeMap<&'a str, NarLocation>> {
    let narinfo_artifacts: Vec<&'a ArtifactRecord> = manifest
        .artifacts
        .iter()
        .filter(|artifact| artifact.kind == ArtifactKind::NarInfo)
        .collect();
    let entries = capture::parallel_try_map(narinfo_artifacts, |artifact| {
        let bytes = capture::control_file(&bundle.join(artifact.path.as_str()), "bundle narinfo")?;
        if bytes.len() > MAX_NARINFO_BYTES
            || aos_release_format::Sha256Digest::of_bytes(&bytes) != artifact.sha256
        {
            bail!("narinfo {} differs from its manifest record", artifact.id);
        }
        let text = std::str::from_utf8(&bytes)
            .with_context(|| format!("narinfo {} is not UTF-8", artifact.id))?;
        let info = aos_nar::info::parse(text)
            .with_context(|| format!("parsing narinfo {}", artifact.id))?;
        if !info.url.starts_with("nar/") {
            bail!("narinfo {} URL is outside nar/", artifact.id);
        }
        BundlePath::parse(info.url.clone())?;
        let file_hash = info
            .file_hash
            .as_deref()
            .with_context(|| format!("narinfo {} has no FileHash", artifact.id))?;
        Ok((
            artifact.id.as_str(),
            NarLocation {
                url: info.url.clone(),
                sha256: aos_nar::cache::canonical_sha256_hex(file_hash)?,
                size: info
                    .file_size
                    .with_context(|| format!("narinfo {} has no FileSize", artifact.id))?,
            },
        ))
    })?;
    Ok(entries.into_iter().collect())
}

/// Materializes the projected surface directly from an already-verified bundle.
///
/// Validates link hygiene and exact path/size structure of `bundle` without
/// re-hashing its immutable payloads, then hardlinks read-only immutable
/// objects (or copies mutable pointers) straight into the projected surface
/// tree. `overlay` adds a composed surface (TUF metadata, release record):
/// each overlay file is either one exact verified addition or identical to
/// the projected object at its path.
///
/// # Errors
/// Returns an error when the bundle structure changed, a member is missing,
/// the manifest path collides, or the overlay carries an unverified object,
/// lacks a verified addition, or disagrees with the projection.
pub fn materialize(
    bundle: &Path,
    verified_files: &[CapturedFile],
    layout: &SurfaceLayout,
    manifest_bytes: &[u8],
    overlay: Option<&Overlay<'_>>,
) -> Result<ProjectedSurface> {
    materialize_with_workers(
        bundle,
        verified_files,
        layout,
        manifest_bytes,
        overlay,
        capture::default_worker_count(),
    )
}

fn materialize_with_workers(
    bundle: &Path,
    verified_files: &[CapturedFile],
    layout: &SurfaceLayout,
    manifest_bytes: &[u8],
    overlay: Option<&Overlay<'_>>,
    workers: usize,
) -> Result<ProjectedSurface> {
    let expected_sizes: BTreeMap<&str, u64> = verified_files
        .iter()
        .map(|file| (file.path.as_str(), file.size_bytes))
        .collect();
    capture::verify_tree_structure(bundle, &expected_sizes)?;

    let temporary = tempfile::Builder::new()
        .prefix("aos-release-surface-")
        .tempdir()?;
    let root = temporary.path().join("surface");
    fs::create_dir(&root)?;
    place_projected_objects(bundle, &root, layout, workers)?;
    write_new(&root.join(&layout.manifest_path), manifest_bytes)?;

    if let Some(overlay) = overlay {
        let copy = temporary.path().join("overlay");
        let files =
            capture::stage_ephemeral_surface_tree_with_workers(overlay.root, &copy, workers)?;
        admit_overlay_with_workers(&copy, &root, &files, overlay.additions, workers)?;
    }
    Ok(ProjectedSurface {
        _temporary: temporary,
        root,
    })
}

/// Materializes the projected surface of an already-verified bundle into `destination`.
///
/// Creates `destination` and hardlinks immutable objects (or copies mutable
/// pointers) straight from `bundle`, avoiding an intermediate tempdir or
/// redundant SHA-256 pass. `destination` must not already exist.
///
/// # Errors
/// Returns an error when `bundle` structure changed, `destination` already
/// exists, a member is missing, or the manifest path collides.
pub fn materialize_into(
    bundle: &Path,
    verified_files: &[CapturedFile],
    layout: &SurfaceLayout,
    manifest_bytes: &[u8],
    destination: &Path,
) -> Result<()> {
    let expected_sizes: BTreeMap<&str, u64> = verified_files
        .iter()
        .map(|file| (file.path.as_str(), file.size_bytes))
        .collect();
    capture::verify_tree_structure(bundle, &expected_sizes)?;
    fs::create_dir(destination)
        .with_context(|| format!("creating projected surface {}", destination.display()))?;
    place_projected_objects(bundle, destination, layout, capture::default_worker_count())?;
    write_new(&destination.join(&layout.manifest_path), manifest_bytes)?;
    Ok(())
}

/// Validates destination uniqueness, creates parent directories, and hardlinks
/// or copies projected objects directly from `bundle` into `root` across up to
/// `workers` threads without creating an intermediate bundle snapshot.
fn place_projected_objects(
    bundle: &Path,
    root: &Path,
    layout: &SurfaceLayout,
    workers: usize,
) -> Result<()> {
    let mut destinations = BTreeSet::new();
    let mut parents = BTreeSet::new();
    for object in &layout.objects {
        if object.surface_path == layout.manifest_path {
            bail!(
                "projected object {} collides with manifest path {}",
                object.bundle_path,
                layout.manifest_path
            );
        }
        if !destinations.insert(object.surface_path.as_str()) {
            bail!(
                "surface layout maps multiple objects to {}",
                object.surface_path
            );
        }
        let destination = root.join(&object.surface_path);
        let parent = destination
            .parent()
            .context("projected surface path has no parent")?;
        parents.insert(parent.to_path_buf());
    }
    for parent in parents {
        fs::create_dir_all(&parent)?;
    }

    let objects: Vec<&ProjectedObject> = layout.objects.iter().collect();
    let _ = capture::parallel_try_map_with_workers(objects, workers, |object| {
        let source = bundle.join(&object.bundle_path);
        let destination = root.join(&object.surface_path);
        if destination.symlink_metadata().is_ok() {
            bail!(
                "projected surface destination already exists: {}",
                object.surface_path
            );
        }
        if is_mutable_surface_object(&object.surface_path) {
            let mut reader = aos_fs::open_regular_nofollow(&source, false)
                .with_context(|| format!("opening {}", object.bundle_path))?;
            let mut writer = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&destination)
                .with_context(|| format!("creating {}", object.surface_path))?;
            io::copy(&mut reader, &mut writer).with_context(|| {
                format!("copying {} to {}", object.bundle_path, object.surface_path)
            })?;
            Ok(())
        } else {
            capture::link_or_copy(&source, &destination).with_context(|| {
                format!("placing {} at {}", object.bundle_path, object.surface_path)
            })
        }
    })?;
    Ok(())
}

fn is_mutable_surface_object(surface_path: &str) -> bool {
    surface_path.starts_with("tuf/")
        || matches!(
            surface_path,
            "HEAD" | "info/refs" | "nix-cache-info" | ".aos-surface"
        )
        || surface_path.ends_with(".json")
}

/// Installs the exact verified additions and checks every other overlay file.
#[cfg(test)]
fn admit_overlay(
    overlay: &Path,
    root: &Path,
    files: &[CapturedFile],
    additions: &[CapturedFile],
) -> Result<()> {
    admit_overlay_with_workers(
        overlay,
        root,
        files,
        additions,
        capture::default_worker_count(),
    )
}

/// Installs verified additions and compares overlapping overlay files in parallel.
fn admit_overlay_with_workers(
    overlay: &Path,
    root: &Path,
    files: &[CapturedFile],
    additions: &[CapturedFile],
    workers: usize,
) -> Result<()> {
    let files_by_path: BTreeMap<&str, &CapturedFile> = files
        .iter()
        .map(|file| (file.path.as_str(), file))
        .collect();
    let mut additions_by_path = BTreeSet::new();
    for addition in additions {
        let relative = addition.path.as_str();
        additions_by_path.insert(relative);
        match files_by_path.get(relative) {
            Some(file) if *file == addition => {}
            Some(_) => bail!("composed surface object {relative} changed after verification"),
            None => bail!("composed surface lost its verified object {relative}"),
        }
    }

    let mut to_install = Vec::new();
    let mut to_compare = Vec::new();
    let mut install_parents = BTreeSet::new();
    for file in files {
        let relative = file.path.as_str();
        let destination = root.join(relative);
        if destination.symlink_metadata().is_ok() {
            to_compare.push(relative);
        } else {
            if !additions_by_path.contains(relative) {
                bail!("composed surface contains an unverified object {relative}");
            }
            let parent = destination
                .parent()
                .context("projected surface path has no parent")?;
            install_parents.insert(parent.to_path_buf());
            to_install.push(relative);
        }
    }

    for parent in install_parents {
        fs::create_dir_all(&parent)?;
    }

    let _ = capture::parallel_try_map_with_workers(to_install, workers, |relative| {
        let source = overlay.join(relative);
        let destination = root.join(relative);
        if destination.symlink_metadata().is_ok() {
            bail!("composed surface destination already exists: {relative}");
        }
        fs::rename(&source, &destination)
            .with_context(|| format!("installing composed surface object {relative}"))
    })?;

    let _ = capture::parallel_try_map_with_workers(to_compare, workers, |relative| {
        let source = overlay.join(relative);
        let destination = root.join(relative);
        if !files_have_identical_bytes(&source, &destination)? {
            bail!("composed surface disagrees with the projected bundle at {relative}");
        }
        Ok(())
    })?;
    Ok(())
}

#[cfg(test)]
fn merge_overlay_file(overlay: &Path, root: &Path, relative: &str) -> Result<()> {
    let source = overlay.join(relative);
    let destination = root.join(relative);
    if destination.exists() {
        if !files_have_identical_bytes(&source, &destination)? {
            bail!("composed surface disagrees with the projected bundle at {relative}");
        }
        return Ok(());
    }
    create_parent(&destination)?;
    fs::rename(&source, &destination)
        .with_context(|| format!("installing composed surface object {relative}"))
}

fn files_have_identical_bytes(left: &Path, right: &Path) -> Result<bool> {
    let mut left_file = aos_fs::open_regular_nofollow(left, false)
        .with_context(|| format!("opening {}", left.display()))?;
    let mut right_file = aos_fs::open_regular_nofollow(right, false)
        .with_context(|| format!("opening {}", right.display()))?;

    let left_meta = left_file
        .metadata()
        .with_context(|| format!("inspecting {}", left.display()))?;
    let right_meta = right_file
        .metadata()
        .with_context(|| format!("inspecting {}", right.display()))?;
    // Two no-follow regular descriptors referencing the same read-only inode
    // carry identical immutable bytes without streaming both copies.
    if left_meta.dev() == right_meta.dev()
        && left_meta.ino() == right_meta.ino()
        && left_meta.mode() & 0o222 == 0
    {
        return Ok(true);
    }
    if left_meta.len() != right_meta.len() {
        return Ok(false);
    }

    let mut left_buf = vec![0u8; COMPARE_CHUNK_BYTES];
    let mut right_buf = vec![0u8; COMPARE_CHUNK_BYTES];
    loop {
        let left_read = read_chunk_or_eof(&mut left_file, &mut left_buf)
            .with_context(|| format!("reading {}", left.display()))?;
        let right_read = read_chunk_or_eof(&mut right_file, &mut right_buf)
            .with_context(|| format!("reading {}", right.display()))?;
        if left_read != right_read || left_buf[..left_read] != right_buf[..right_read] {
            return Ok(false);
        }
        if left_read == 0 {
            return Ok(true);
        }
    }
}

fn read_chunk_or_eof(reader: &mut impl io::Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        match reader.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(read) => total += read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(total)
}

fn create_parent(path: &Path) -> Result<()> {
    let parent = path
        .parent()
        .context("projected surface path has no parent")?;
    fs::create_dir_all(parent)?;
    Ok(())
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    create_parent(path)?;
    aos_fs::write_new(path, bytes, 0o644)
        .with_context(|| format!("release bundle collides with {}", path.display()))
}

#[cfg(test)]
mod tests {
    use aos_release_format::artifact::{ArtifactRelationship, Compression};
    use aos_release_format::digest::Sha256Digest;

    use super::*;

    fn record(id: &str, kind: ArtifactKind, path: &str, bytes: &[u8]) -> ArtifactRecord {
        ArtifactRecord {
            id: id.to_owned(),
            kind,
            platform: None,
            system_variant: None,
            image: None,
            path: BundlePath::parse(path).unwrap_or_else(|error| panic!("{error}")),
            size_bytes: bytes.len() as u64,
            sha256: Sha256Digest::of_bytes(bytes),
            media_type: "application/octet-stream".to_owned(),
            compression: Compression::None,
            derivation: None,
            output: None,
            store_path: None,
            nar_hash: None,
            relationships: Vec::new(),
        }
    }

    fn location(bytes: &[u8]) -> NarLocation {
        NarLocation {
            url: "nar/abc.nar.zst".to_owned(),
            sha256: Sha256Digest::of_bytes(bytes).hex(),
            size: bytes.len() as u64,
        }
    }

    #[test]
    fn artifact_records_select_their_surface_paths() -> Result<()> {
        let narinfo = record(
            "narinfo/abc",
            ArtifactKind::NarInfo,
            "cache/narinfo/abc.narinfo",
            b"i",
        );
        let mut nar = record(
            "package/aos",
            ArtifactKind::PackageNar,
            "packages/aos.nar.zst",
            b"nar",
        );
        nar.relationships.push(ArtifactRelationship {
            relation: ArtifactRelation::AuthenticatedBy,
            target: "narinfo/abc".to_owned(),
        });
        let registry = record(
            "registry/head",
            ArtifactKind::RegistryObject,
            "registry/HEAD",
            b"h",
        );
        let info = record(
            "cache/configuration",
            ArtifactKind::RegistryObject,
            "cache/nix-cache-info",
            b"c",
        );
        let image = record(
            "image/disk",
            ArtifactKind::Provenance,
            "images/aos/x86_64-linux/disk",
            b"d",
        );
        let plan = record(
            "control/plan",
            ArtifactKind::Provenance,
            "release-plan.json",
            b"p",
        );
        let artifacts = [narinfo, nar, registry, info, image, plan];
        let by_id: BTreeMap<_, _> = artifacts.iter().map(|a| (a.id.as_str(), a)).collect();
        let urls = BTreeMap::from([("narinfo/abc", location(b"nar"))]);
        let prefix = "releases/edge/2026.9.0-dev.20260929.1";
        let map = |index: usize| surface_path(&artifacts[index], &by_id, &urls, prefix);

        assert_eq!(map(0)?.as_deref(), Some("abc.narinfo"));
        assert_eq!(map(1)?.as_deref(), Some("nar/abc.nar.zst"));
        assert_eq!(map(2)?.as_deref(), Some("HEAD"));
        assert_eq!(map(3)?.as_deref(), Some("nix-cache-info"));
        assert_eq!(
            map(4)?.as_deref(),
            Some("releases/edge/2026.9.0-dev.20260929.1/images/aos/x86_64-linux/disk")
        );
        assert_eq!(map(5)?, None);
        Ok(())
    }

    #[test]
    fn nar_identity_must_match_its_narinfo() {
        let narinfo = record(
            "narinfo/abc",
            ArtifactKind::NarInfo,
            "cache/narinfo/abc.narinfo",
            b"i",
        );
        let mut nar = record(
            "package/aos",
            ArtifactKind::PackageNar,
            "packages/aos.nar.zst",
            b"nar",
        );
        nar.relationships.push(ArtifactRelationship {
            relation: ArtifactRelation::AuthenticatedBy,
            target: "narinfo/abc".to_owned(),
        });
        let artifacts = [narinfo, nar];
        let by_id: BTreeMap<_, _> = artifacts.iter().map(|a| (a.id.as_str(), a)).collect();
        let urls = BTreeMap::from([("narinfo/abc", location(b"other"))]);
        assert!(surface_path(&artifacts[1], &by_id, &urls, "releases/edge/1").is_err());
    }

    #[test]
    fn overlay_must_agree_with_projected_objects() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let overlay = temp.path().join("overlay");
        let root = temp.path().join("root");
        fs::create_dir_all(overlay.join("tuf"))?;
        fs::create_dir_all(&root)?;
        fs::write(overlay.join("tuf/timestamp.json"), b"ts")?;
        fs::write(overlay.join("HEAD"), b"head")?;
        fs::write(root.join("HEAD"), b"head")?;
        merge_overlay_file(&overlay, &root, "tuf/timestamp.json")?;
        merge_overlay_file(&overlay, &root, "HEAD")?;
        assert_eq!(fs::read(root.join("tuf/timestamp.json"))?, b"ts");

        fs::write(overlay.join("other"), b"one")?;
        fs::write(root.join("other"), b"two")?;
        assert!(merge_overlay_file(&overlay, &root, "other").is_err());
        Ok(())
    }

    #[test]
    fn overlay_admits_only_exact_verified_additions() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let overlay = temp.path().join("overlay");
        let root = temp.path().join("root");
        fs::create_dir_all(overlay.join("tuf"))?;
        fs::create_dir_all(&root)?;
        fs::write(overlay.join("tuf/7.snapshot.json"), b"snapshot")?;
        fs::write(overlay.join("HEAD"), b"head")?;
        fs::write(root.join("HEAD"), b"head")?;
        let verified = |bytes: &[u8]| -> Result<CapturedFile> {
            Ok(CapturedFile {
                path: BundlePath::parse("tuf/7.snapshot.json")?,
                size_bytes: bytes.len() as u64,
                sha256: Sha256Digest::of_bytes(bytes),
            })
        };
        let files = |dir: &Path| capture::copy_ephemeral_surface_tree(dir, &temp.path().join("c"));

        // An identical projected object and an exact addition are admitted.
        let captured = files(&overlay)?;
        fs::remove_dir_all(temp.path().join("c"))?;
        admit_overlay(&overlay, &root, &captured, &[verified(b"snapshot")?])?;
        assert_eq!(fs::read(root.join("tuf/7.snapshot.json"))?, b"snapshot");

        // An addition whose bytes changed after verification is rejected.
        let fresh = temp.path().join("fresh");
        fs::create_dir_all(&fresh)?;
        assert!(admit_overlay(&overlay, &fresh, &captured, &[verified(b"other")?]).is_err());

        // An object that is neither verified nor projected is rejected.
        fs::write(overlay.join("tuf/7.snapshot.json"), b"snapshot")?;
        fs::write(overlay.join("tuf/unreviewed.json"), b"extra")?;
        let captured = files(&overlay)?;
        let fresh = temp.path().join("fresh-2");
        fs::create_dir_all(&fresh)?;
        fs::write(fresh.join("HEAD"), b"head")?;
        assert!(admit_overlay(&overlay, &fresh, &captured, &[verified(b"snapshot")?]).is_err());
        Ok(())
    }

    #[test]
    fn parallel_materialize_matches_single_worker_and_rejects_tampering() -> Result<()> {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let temp = tempfile::tempdir()?;
        let bundle = temp.path().join("bundle");
        fs::create_dir_all(bundle.join("registry/objects/aa"))?;
        fs::create_dir_all(bundle.join("packages"))?;
        fs::create_dir_all(bundle.join("cache/narinfo"))?;
        fs::write(bundle.join("release-plan.json"), b"{\"plan\":1}")?;
        fs::write(bundle.join("release-manifest.json"), b"{\"manifest\":1}")?;
        fs::write(bundle.join("registry/HEAD"), b"ref: refs/heads/stable\n")?;
        fs::write(
            bundle.join("cache/nix-cache-info"),
            b"StoreDir: /nix/store\n",
        )?;

        let mut objects = vec![
            ProjectedObject {
                bundle_path: "registry/HEAD".to_owned(),
                surface_path: "HEAD".to_owned(),
            },
            ProjectedObject {
                bundle_path: "cache/nix-cache-info".to_owned(),
                surface_path: "nix-cache-info".to_owned(),
            },
        ];

        for idx in 0..32_u32 {
            let nar_rel = format!("packages/pkg-{idx:02}.nar.zst");
            let nar_path = bundle.join(&nar_rel);
            fs::write(&nar_path, format!("nar-bytes-{idx:02}-").repeat(128))?;
            if idx % 2 == 0 {
                fs::set_permissions(&nar_path, fs::Permissions::from_mode(0o444))?;
            }
            objects.push(ProjectedObject {
                bundle_path: nar_rel,
                surface_path: format!("nar/pkg-{idx:02}.nar.zst"),
            });

            let obj_rel = format!("registry/objects/aa/obj-{idx:02}");
            let obj_path = bundle.join(&obj_rel);
            fs::write(&obj_path, format!("git-obj-{idx:02}"))?;
            fs::set_permissions(&obj_path, fs::Permissions::from_mode(0o444))?;
            objects.push(ProjectedObject {
                bundle_path: obj_rel,
                surface_path: format!("objects/aa/obj-{idx:02}"),
            });
        }
        objects.sort_by(|left, right| left.surface_path.cmp(&right.surface_path));

        let captured = capture::bundle(&bundle)?;
        let layout = SurfaceLayout {
            objects,
            by_artifact: BTreeMap::new(),
            manifest_path: "releases/edge/1.0.0/release-manifest.json".to_owned(),
        };

        // Compose an overlay carrying both overlapping files and verified additions.
        let overlay_root = temp.path().join("overlay-src");
        fs::create_dir_all(overlay_root.join("tuf"))?;
        fs::create_dir_all(overlay_root.join("nar"))?;
        fs::write(overlay_root.join("HEAD"), b"ref: refs/heads/stable\n")?;
        fs::write(
            overlay_root.join("tuf/1.snapshot.json"),
            b"{\"snapshot\":1}",
        )?;
        fs::write(overlay_root.join("tuf/1.targets.json"), b"{\"targets\":1}")?;
        for idx in 0..8_u32 {
            let path = overlay_root.join(format!("nar/pkg-{idx:02}.nar.zst"));
            fs::write(&path, format!("nar-bytes-{idx:02}-").repeat(128))?;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o444))?;
        }
        let additions = vec![
            CapturedFile {
                path: BundlePath::parse("tuf/1.snapshot.json")?,
                size_bytes: 14,
                sha256: Sha256Digest::of_bytes(b"{\"snapshot\":1}"),
            },
            CapturedFile {
                path: BundlePath::parse("tuf/1.targets.json")?,
                size_bytes: 13,
                sha256: Sha256Digest::of_bytes(b"{\"targets\":1}"),
            },
        ];
        let overlay = Overlay {
            root: &overlay_root,
            additions: &additions,
        };

        let seq = materialize_with_workers(
            &bundle,
            &captured.files,
            &layout,
            &captured.manifest_bytes,
            Some(&overlay),
            1,
        )?;
        let par = materialize_with_workers(
            &bundle,
            &captured.files,
            &layout,
            &captured.manifest_bytes,
            Some(&overlay),
            8,
        )?;

        let seq_tree = capture::copy_surface_tree(seq.root(), &temp.path().join("check-seq"))?;
        let par_tree = capture::copy_surface_tree(par.root(), &temp.path().join("check-par"))?;
        assert_eq!(par_tree, seq_tree);

        // Tampered overlapping overlay file must fail closed under parallel admission.
        fs::set_permissions(
            overlay_root.join("nar/pkg-00.nar.zst"),
            fs::Permissions::from_mode(0o644),
        )?;
        fs::write(overlay_root.join("nar/pkg-00.nar.zst"), b"tampered-nar")?;
        assert!(
            materialize_with_workers(
                &bundle,
                &captured.files,
                &layout,
                &captured.manifest_bytes,
                Some(&overlay),
                8,
            )
            .is_err()
        );

        // Symlink inside bundle must fail closed under parallel materialization.
        symlink(bundle.join("registry/HEAD"), bundle.join("registry/link"))?;
        assert!(
            materialize_with_workers(
                &bundle,
                &captured.files,
                &layout,
                &captured.manifest_bytes,
                None,
                8,
            )
            .is_err()
        );
        Ok(())
    }
}
