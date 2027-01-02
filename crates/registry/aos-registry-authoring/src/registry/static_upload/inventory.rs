//! Static git-origin file discovery, receipt validation, and HTTP metadata classification.

use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, bail};
use aos_nix_cache::backend::{IMMUTABLE_CACHE_CONTROL, MUTABLE_CACHE_CONTROL};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};

use crate::registry::{objectstore, publication_surface};

use super::{StaticOriginClass, StaticOriginFile};

/// Collect the git-origin file set in safe upload order.
///
/// Walks the registry's git directory (`HEAD`, `info/refs`, `objects/`,
/// `releases/`, `channels/`) plus its descriptor-pinned
/// `aos-image-staging/images/` area, classifies each file, and sorts
/// phase-first then by path. Disk images never enter Git objects or packs.
/// Missing optional directories are skipped. The static binary cache is
/// uploaded separately (see the module docs).
///
/// # Errors
///
/// Returns an error if the git directory cannot be resolved, a directory
/// cannot be read, or a file path contains non-UTF-8 or unsafe components.
pub fn collect_static_origin_files(registry_dir: &Path) -> Result<Vec<StaticOriginFile>> {
    let git_dir = objectstore::repo_git_dir(registry_dir)?;
    let mut files = Vec::new();

    push_file(&mut files, &git_dir, "HEAD", StaticOriginClass::Mutable)?;
    push_file(
        &mut files,
        &git_dir,
        "info/refs",
        StaticOriginClass::Mutable,
    )?;
    push_dir(&mut files, &git_dir, "objects", classify_origin_path)?;
    push_dir(&mut files, &git_dir, "releases", classify_origin_path)?;
    push_dir(
        &mut files,
        &git_dir.join("aos-image-staging"),
        "images",
        |path| {
            if path.ends_with("image-info.json") {
                Ok(StaticOriginClass::Immutable)
            } else {
                Ok(StaticOriginClass::ImageDisk)
            }
        },
    )?;
    push_dir(&mut files, &git_dir, "channels", |_| {
        Ok(StaticOriginClass::Mutable)
    })?;
    push_dir(
        &mut files,
        &git_dir.join("aos-static-origin"),
        "publication-receipts",
        |_| Ok(StaticOriginClass::Receipt),
    )?;
    if files.iter().any(|file| {
        matches!(
            file.class,
            StaticOriginClass::ImageDisk | StaticOriginClass::Receipt
        )
    }) {
        let repository = git2::Repository::open(registry_dir)
            .or_else(|_| git2::Repository::open_bare(&git_dir))
            .context("opening static origin to resolve its publication commit")?;
        let commit = repository
            .head()
            .context("reading static origin HEAD")?
            .peel_to_commit()
            .context("resolving static origin publication commit")?
            .id();
        let required = format!("publication-receipts/{commit}.json");
        if let Some(receipt) = files
            .iter()
            .find(|file| file.class == StaticOriginClass::Receipt && file.relative_path == required)
            .cloned()
        {
            add_receipt_image_objects(&mut files, &git_dir, commit, &receipt)?;
        } else {
            bail!("published image catalog has no durable receipt for current commit {commit}");
        }
    }

    for index in files
        .iter()
        .filter(|file| file.class == StaticOriginClass::PackIndex)
    {
        let companion = aos_registry_format::pack_index::companion_pack_path(&index.relative_path)
            .with_context(|| format!("deriving companion pack path for {}", index.relative_path))?;
        let pack = files
            .iter()
            .find(|file| file.relative_path == companion)
            .with_context(|| {
                format!(
                    "static-origin pack index has no companion pack: {}",
                    index.relative_path
                )
            })?;
        publication_surface::read_and_validate_pack_index_pair(
            &index.relative_path,
            &index.source,
            &pack.source,
        )?;
    }

    files.sort_by(|a, b| {
        a.class
            .cmp(&b.class)
            .then_with(|| a.relative_path.cmp(&b.relative_path))
    });
    Ok(files)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ImagePublicationReceipt {
    schema_version: u32,
    commit: String,
    registry: String,
    catalog_digest: String,
    objects: Vec<ImagePublicationReceiptObject>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ImagePublicationReceiptObject {
    key: String,
    role: String,
    byte_size: u64,
    sha256: String,
}

const MAX_IMAGE_RECEIPT_BYTES: usize = 1024 * 1024;

fn add_receipt_image_objects(
    files: &mut Vec<StaticOriginFile>,
    git_dir: &Path,
    commit: git2::Oid,
    receipt_file: &StaticOriginFile,
) -> Result<()> {
    let bytes = match aos_fs::read_regular(
        &receipt_file.source,
        aos_fs::RegularReadOptions::nofollow(MAX_IMAGE_RECEIPT_BYTES),
    ) {
        Ok(bytes) => bytes,
        Err(error) if error.is_exceeds_limit() => {
            bail!("image publication receipt exceeds the 1 MiB producer limit");
        }
        Err(error) => {
            return Err(error).context("reading current image publication receipt");
        }
    };
    let receipt: ImagePublicationReceipt =
        serde_json::from_slice(&bytes).context("parsing current image publication receipt")?;
    if receipt.schema_version != 1 || receipt.commit != commit.to_string() {
        bail!("image publication receipt does not match current commit");
    }
    let mut digest_objects = Vec::with_capacity(receipt.objects.len());
    let mut seen = std::collections::BTreeSet::new();
    for object in &receipt.objects {
        if object.byte_size == 0 || !seen.insert(object.key.clone()) {
            bail!("image publication receipt contains an invalid or repeated object");
        }
        let path_digest =
            aos_registry_format::manifest::immutable_image_object_sha256(&object.key)?
                .context("image publication receipt contains a non-canonical object key")?;
        if path_digest != object.sha256 {
            bail!("image publication receipt object key and SHA-256 disagree");
        }
        let class = match object.role.as_str() {
            "disk" => StaticOriginClass::ImageDisk,
            "image-info" => StaticOriginClass::Immutable,
            _ => bail!("image publication receipt contains an unknown object role"),
        };
        digest_objects.push((
            object.key.as_str(),
            object.role.as_str(),
            object.byte_size,
            object.sha256.as_str(),
        ));
        if let Some(file) = files
            .iter_mut()
            .find(|file| file.relative_path == object.key)
        {
            file.class = class;
            file.sha256 = Some(object.sha256.clone());
            file.byte_size = Some(object.byte_size);
        } else {
            files.push(StaticOriginFile {
                relative_path: object.key.clone(),
                source: git_dir.join("aos-image-staging").join(&object.key),
                class,
                content_type: content_type(&object.key),
                cache_control: cache_control(class),
                content_disposition: image_content_disposition(&object.key)?,
                sha256: Some(object.sha256.clone()),
                byte_size: Some(object.byte_size),
            });
        }
    }
    let digest =
        aos_registry_format::manifest::image_catalog_digest(&receipt.registry, digest_objects);
    if digest != receipt.catalog_digest {
        bail!("image publication receipt catalog digest is invalid");
    }
    Ok(())
}

/// Sum the on-disk size of every collected file.
pub(super) fn total_bytes(files: &[StaticOriginFile]) -> Result<u64> {
    let mut bytes = 0u64;
    for file in files {
        bytes += match std::fs::metadata(&file.source) {
            Ok(metadata) => metadata.len(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => file
                .byte_size
                .context("missing static-origin source has no signed byte size")?,
            Err(error) => {
                return Err(error).with_context(|| format!("stat {}", file.source.display()));
            }
        };
    }
    Ok(bytes)
}

/// Add a single optional file under `root`; missing files are skipped.
fn push_file(
    files: &mut Vec<StaticOriginFile>,
    root: &Path,
    relative_path: &str,
    class: StaticOriginClass,
) -> Result<()> {
    let source = root.join(relative_path);
    if source.is_file() {
        push_source(files, root, source, class)?;
    }
    Ok(())
}

/// Recursively add every file under `root/relative_dir`, classifying each
/// path with `classify`; a missing directory is skipped.
fn push_dir<F>(
    files: &mut Vec<StaticOriginFile>,
    root: &Path,
    relative_dir: &str,
    classify: F,
) -> Result<()>
where
    F: Fn(&str) -> Result<StaticOriginClass> + Copy,
{
    let dir = root.join(relative_dir);
    if !dir.exists() {
        return Ok(());
    }
    collect_dir(files, root, &dir, classify)
}

fn collect_dir<F>(
    files: &mut Vec<StaticOriginFile>,
    root: &Path,
    dir: &Path,
    classify: F,
) -> Result<()>
where
    F: Fn(&str) -> Result<StaticOriginClass> + Copy,
{
    for entry in std::fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            collect_dir(files, root, &path, classify)?;
        } else if path.is_file() {
            let relative_path = relative_path(root, &path)?;
            let class = classify(&relative_path)?;
            validate_pack_index(&relative_path, &path)?;
            files.push(StaticOriginFile {
                content_type: content_type(&relative_path),
                cache_control: cache_control(class),
                content_disposition: image_content_disposition(&relative_path)?,
                sha256: static_sha256(&relative_path, &path)?,
                byte_size: Some(std::fs::metadata(&path)?.len()),
                relative_path,
                source: path,
                class,
            });
        }
    }
    Ok(())
}

/// Append one source file with its derived metadata to the file list.
fn push_source(
    files: &mut Vec<StaticOriginFile>,
    root: &Path,
    source: PathBuf,
    class: StaticOriginClass,
) -> Result<()> {
    let relative_path = relative_path(root, &source)?;
    validate_pack_index(&relative_path, &source)?;
    files.push(StaticOriginFile {
        content_type: content_type(&relative_path),
        cache_control: cache_control(class),
        content_disposition: image_content_disposition(&relative_path)?,
        sha256: static_sha256(&relative_path, &source)?,
        byte_size: Some(std::fs::metadata(&source)?.len()),
        relative_path,
        source,
        class,
    });
    Ok(())
}

/// Classify a path under `objects/` or `releases/` using the delivery contract.
///
/// Loose Git paths identify the decompressed object, not its zlib bytes, so a
/// canonical wire encoding may replace an older equivalent representation.
/// Packs remain byte-addressed immutable payloads, while pack indexes and
/// `info/*` files are replaceable.
fn classify_origin_path(relative_path: &str) -> Result<StaticOriginClass> {
    if aos_registry_format::keymap::is_git_pack_index_path(relative_path) {
        Ok(StaticOriginClass::PackIndex)
    } else if aos_registry_format::keymap::cache_control(relative_path)
        == aos_registry_format::keymap::MUTABLE_CACHE_CONTROL
    {
        Ok(StaticOriginClass::Mutable)
    } else {
        Ok(StaticOriginClass::Immutable)
    }
}

/// Render `path` relative to `root` as a `/`-joined string, rejecting
/// non-UTF-8, `..`, and other unsafe components.
fn relative_path(root: &Path, path: &Path) -> Result<String> {
    let rel = path
        .strip_prefix(root)
        .with_context(|| format!("{} is not under {}", path.display(), root.display()))?;
    let mut parts = Vec::new();
    for component in rel.components() {
        match component {
            Component::Normal(part) => {
                let part = part
                    .to_str()
                    .ok_or_else(|| anyhow::anyhow!("path is not UTF-8: {}", path.display()))?;
                if part.is_empty() || part == "." || part == ".." || part.contains('\\') {
                    bail!("unsafe static-origin path component '{part}'");
                }
                parts.push(part);
            }
            _ => bail!("unsafe static-origin path: {}", path.display()),
        }
    }
    Ok(parts.join("/"))
}

/// Map a mutability class to its `Cache-Control` header value.
fn cache_control(class: StaticOriginClass) -> &'static str {
    match class {
        StaticOriginClass::ImageDisk
        | StaticOriginClass::Immutable
        | StaticOriginClass::Receipt => IMMUTABLE_CACHE_CONTROL,
        StaticOriginClass::PackIndex | StaticOriginClass::Mutable => MUTABLE_CACHE_CONTROL,
    }
}

fn validate_pack_index(relative_path: &str, source: &Path) -> Result<()> {
    if !aos_registry_format::keymap::is_git_pack_index_path(relative_path) {
        return Ok(());
    }
    let limit = usize::try_from(aos_registry_format::pack_index::MAX_PUBLISHED_PACK_INDEX_BYTES)
        .context("pack index limit exceeds platform usize")?;
    let bytes = match aos_fs::read_regular(source, aos_fs::RegularReadOptions::nofollow(limit)) {
        Ok(bytes) => bytes,
        Err(error) if error.is_exceeds_limit() => {
            bail!(
                "pack index '{}' exceeds the {}-byte publication limit",
                relative_path,
                aos_registry_format::pack_index::MAX_PUBLISHED_PACK_INDEX_BYTES
            );
        }
        Err(error) => {
            return Err(error).with_context(|| format!("reading pack index {}", source.display()));
        }
    };
    aos_registry_format::pack_index::validate(relative_path, &bytes)
        .with_context(|| format!("validating pack index {relative_path}"))
}

/// Pick a `Content-Type` for a git-origin path by name and extension.
pub(super) fn content_type(relative_path: &str) -> &'static str {
    if let Ok(parsed) =
        aos_registry_format::manifest::parse_canonical_release_image_object_key(relative_path)
    {
        if parsed.artifact == "metadata" {
            return "application/vnd.aos.image-info+json";
        }
        return aos_registry_format::manifest::direct_image_format_spec(parsed.artifact)
            .map_or("application/octet-stream", |spec| spec.media_type);
    }
    if relative_path == "HEAD"
        || relative_path == "info/refs"
        || relative_path.starts_with("objects/info/")
        || (relative_path.starts_with("releases/")
            && aos_registry_format::keymap::cache_control(relative_path)
                == aos_registry_format::keymap::MUTABLE_CACHE_CONTROL)
    {
        "text/plain"
    } else if relative_path.ends_with(".pack") {
        "application/x-git-packed-objects"
    } else if relative_path.ends_with(".idx") {
        "application/x-git-packed-objects-toc"
    } else if relative_path.starts_with("images/")
        && (relative_path.ends_with(".img.zst") || relative_path.ends_with(".raw.zst"))
    {
        "application/vnd.aos.disk-image.raw+zstd"
    } else if relative_path.starts_with("images/")
        && (relative_path.ends_with(".img.xz") || relative_path.ends_with(".raw.xz"))
    {
        "application/vnd.aos.disk-image.raw+xz"
    } else if relative_path.starts_with("images/") && relative_path.ends_with(".qcow2.xz") {
        "application/vnd.aos.disk-image.qcow2+xz"
    } else if relative_path.starts_with("images/") && relative_path.ends_with(".vmdk.xz") {
        "application/vnd.aos.disk-image.vmdk+xz"
    } else if relative_path.starts_with("images/") && relative_path.ends_with(".vhd.xz") {
        "application/vnd.aos.disk-image.vhd+xz"
    } else if relative_path.ends_with(".zst") {
        "application/zstd"
    } else if relative_path.ends_with(".xz") {
        "application/x-xz"
    } else if relative_path.ends_with(".wasm") {
        "application/wasm"
    } else if relative_path.ends_with(".html") {
        "text/html; charset=utf-8"
    } else if relative_path.ends_with(".js") {
        "text/javascript"
    } else if relative_path.ends_with(".css") {
        "text/css"
    } else if relative_path.starts_with("images/") && relative_path.ends_with("image-info.json") {
        "application/vnd.aos.image-info+json"
    } else if relative_path.starts_with("images/") && relative_path.ends_with(".qcow2") {
        "application/vnd.aos.disk-image.qcow2"
    } else if relative_path.starts_with("images/") && relative_path.ends_with(".vmdk") {
        "application/x-vmdk"
    } else if relative_path.starts_with("images/") && relative_path.ends_with(".vhd") {
        "application/vnd.aos.disk-image.vhd"
    } else if relative_path.starts_with("publication-receipts/") && relative_path.ends_with(".json")
    {
        "application/vnd.aos.image-publication-receipt+json"
    } else if relative_path.ends_with(".json") {
        "application/json"
    } else {
        "application/octet-stream"
    }
}

fn static_sha256(relative_path: &str, source: &Path) -> Result<Option<String>> {
    if let Some(digest) =
        aos_registry_format::manifest::immutable_image_object_sha256(relative_path)?
    {
        return Ok(Some(digest));
    }
    if relative_path.starts_with("publication-receipts/") {
        let bytes = crate::fs_io::read_bounded_bytes(source, MAX_IMAGE_RECEIPT_BYTES)
            .with_context(|| format!("reading publication receipt {}", source.display()))?;
        return Ok(Some(hex::encode(Sha256::digest(bytes))));
    }
    if aos_registry_format::keymap::is_git_pack_path(relative_path) {
        let bytes = publication_surface::read_bounded_regular_nofollow(
            source,
            aos_registry_format::pack_index::MAX_PUBLISHED_PACK_BYTES,
        )?;
        aos_registry_format::pack_index::validate_pack(relative_path, &bytes)
            .with_context(|| format!("validating Git pack {relative_path}"))?;
        let digest = hex::encode(Sha256::digest(&bytes));
        return Ok(Some(digest));
    }
    Ok(None)
}

fn image_content_disposition(relative_path: &str) -> Result<Option<String>> {
    if !relative_path.starts_with("images/") {
        return Ok(None);
    }
    let filename = relative_path
        .rsplit('/')
        .next()
        .context("image object path has no filename")?;
    if filename.is_empty()
        || !filename.is_ascii()
        || !filename
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        || filename.contains("..")
    {
        bail!("unsafe immutable image filename '{filename}'");
    }
    Ok(Some(format!("attachment; filename=\"{filename}\"")))
}
