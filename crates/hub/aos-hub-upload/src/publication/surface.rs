//! The files of a prepared registry, as one publication.
//!
//! A registry prepared with `apr` is a folder with `HEAD`, `info/refs`, Git
//! objects and packages. The publication lists each file with its checksum, and
//! names the commit its default branch points at. The rules mirror the
//! command-line uploader, so both derive the same publication from one folder.

use aos_hub_api::direct_upload::valid_direct_digest;
use aos_hub_api::{BeginRegistryPublicationRequest, RegistryPublicationObjectInput};
use aos_registry_format::keymap;
use sha2::{Digest as _, Sha256};

use super::model::inventory_digest;

/// Largest `info/refs` a publication may contain.
pub(crate) const MAX_REFS_BYTES: u64 = 4 * 1024 * 1024;
/// Largest `HEAD` a publication may contain.
pub(crate) const MAX_HEAD_BYTES: u64 = 4096;
/// Most files one publication may contain.
const MAX_FILES: usize = aos_hub_api::limits::MAX_PUBLICATION_OBJECTS;

/// One file of the folder, after it was read.
pub(crate) struct SurfaceFile {
    /// Path below the registry's root.
    pub path: String,
    /// Lowercase SHA-256 of the contents.
    pub sha256: String,
    /// Length in bytes.
    pub byte_size: u64,
}

/// What to do with one path found in the chosen folder.
#[derive(Debug, Eq, PartialEq)]
pub(crate) enum PathUse {
    /// Belongs to the registry.
    Publish,
    /// Safe to leave out, such as files that desktop systems add.
    Skip,
    /// Shows that the folder is not a prepared registry.
    Refuse(String),
}

/// Decides whether `path`, relative to the registry's root, is published.
pub(crate) fn classify(path: &str) -> PathUse {
    let name = path.rsplit('/').next().unwrap_or(path);
    if matches!(name, ".DS_Store" | "Thumbs.db" | "desktop.ini") || name.starts_with("._") {
        return PathUse::Skip;
    }
    // Container layers join a registry only through a container push, which
    // records the repository they belong to.
    if path.starts_with(keymap::OCI_BLOB_KEY_PREFIX) {
        return PathUse::Skip;
    }
    if path.len() > 512 {
        return PathUse::Refuse(format!("The path of {name} is longer than 512 characters."));
    }
    if !keymap::is_machine_path(path) {
        return PathUse::Refuse(format!("{path} isn't part of a registry."));
    }
    PathUse::Publish
}

/// Finds the registry's root among the paths of a chosen folder.
///
/// People often pick the folder itself or its parent. The shallowest `HEAD`
/// next to an `info/refs` marks the root; the result is its prefix, which is
/// empty or ends in `/`.
pub(crate) fn root_prefix<'a>(paths: impl Iterator<Item = &'a str>) -> Option<String> {
    let paths: std::collections::BTreeSet<&str> = paths.collect();
    paths
        .iter()
        .filter_map(|path| path.strip_suffix("info/refs"))
        .filter(|prefix| prefix.is_empty() || prefix.ends_with('/'))
        .filter(|prefix| paths.contains(format!("{prefix}HEAD").as_str()))
        .min_by_key(|prefix| prefix.matches('/').count())
        .map(str::to_owned)
}

/// Describes the folder's files as one publication of `registry`.
///
/// The generation is the digest of the complete list, so choosing the same
/// files again resumes the same publication.
///
/// # Errors
///
/// Returns what is missing or malformed, in words for the person publishing.
pub(crate) fn describe(
    registry: &str,
    files: Vec<SurfaceFile>,
    refs: &[u8],
    head: &[u8],
) -> Result<BeginRegistryPublicationRequest, String> {
    if files.len() > MAX_FILES {
        return Err(format!(
            "This folder has {} files. One publication can contain at most {MAX_FILES}.",
            files.len()
        ));
    }

    if let Some(file) = files.iter().find(|file| !names_its_contents(file)) {
        return Err(format!(
            "{} doesn't have the name its contents require, so it may be damaged. Prepare the registry again with apr.",
            file.path
        ));
    }

    let objects = files
        .into_iter()
        .map(|file| {
            Ok(RegistryPublicationObjectInput {
                kind: if keymap::is_mutable_path(&file.path) {
                    "mutable_pointer"
                } else {
                    "immutable"
                }
                .into(),
                media_type: keymap::content_type(&file.path).into(),
                sha256: file.sha256,
                byte_size: i64::try_from(file.byte_size)
                    .map_err(|_| format!("{} is too large to publish.", file.path))?,
                path: file.path,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;

    Ok(BeginRegistryPublicationRequest {
        registry: registry.into(),
        generation: inventory_digest(&objects)?,
        refs_digest: hex::encode(Sha256::digest(refs)),
        default_commit: default_commit(refs, head)?,
        parent_publication_id: String::new(),
        objects,
    })
}

/// Checks the checksum that package archives carry in their names.
///
/// The Hub refuses the whole publication otherwise, and only after the list
/// was sent.
fn names_its_contents(file: &SurfaceFile) -> bool {
    let Some(name) = file.path.strip_prefix("nar/") else {
        return true;
    };
    let stem = name
        .strip_suffix(".nar.zst")
        .or_else(|| name.strip_suffix(".nar.xz"))
        .or_else(|| name.strip_suffix(".nar"));
    stem.and_then(|stem| stem.rsplit_once("-sha256-"))
        .is_some_and(|(_, digest)| digest == file.sha256)
}

fn default_commit(refs: &[u8], head: &[u8]) -> Result<String, String> {
    let unreadable = "The registry's HEAD or info/refs file isn't readable text.";
    let head = std::str::from_utf8(head).map_err(|_| unreadable)?.trim();
    let refs = std::str::from_utf8(refs).map_err(|_| unreadable)?;

    let commit = match head.strip_prefix("ref: ") {
        Some(branch) => refs
            .lines()
            .filter_map(|line| line.split_once('\t'))
            .find_map(|(commit, name)| (name == branch).then_some(commit))
            .ok_or_else(|| {
                format!("HEAD points at {branch}, which info/refs doesn't list. Prepare the registry again with apr.")
            })?,
        None => head,
    };
    if !valid_direct_digest(commit) {
        return Err("The registry's default branch doesn't point at a SHA-256 commit.".into());
    }
    Ok(commit.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(path: &str) -> SurfaceFile {
        SurfaceFile {
            path: path.into(),
            sha256: "a".repeat(64),
            byte_size: 9,
        }
    }

    #[test]
    fn a_folder_becomes_one_repeatable_publication() {
        let commit = "b".repeat(64);
        let refs = format!("{commit}\trefs/heads/main\n");
        let plan = |files| {
            describe(
                "acme/main",
                files,
                refs.as_bytes(),
                b"ref: refs/heads/main\n",
            )
        };

        let archive = format!("nar/x-sha256-{}.nar", "a".repeat(64));
        let first = plan(vec![file("HEAD"), file("info/refs"), file(&archive)]).unwrap();
        let reordered = plan(vec![file(&archive), file("info/refs"), file("HEAD")]).unwrap();

        assert_eq!(first.default_commit, commit);
        assert_eq!(first.generation, reordered.generation);
        assert_eq!(first.refs_digest, hex::encode(Sha256::digest(&refs)));
        let kinds: Vec<_> = first
            .objects
            .iter()
            .map(|item| item.kind.as_str())
            .collect();
        assert_eq!(kinds, ["mutable_pointer", "mutable_pointer", "immutable"]);

        let damaged = format!("nar/x-sha256-{}.nar.zst", "c".repeat(64));
        assert!(plan(vec![file(&damaged)]).unwrap_err().contains("damaged"));
    }

    #[test]
    fn a_missing_branch_is_explained() {
        let error = describe(
            "acme/main",
            vec![file("HEAD")],
            b"",
            b"ref: refs/heads/main",
        )
        .unwrap_err();
        assert!(error.contains("refs/heads/main"));

        let error = describe("acme/main", vec![file("HEAD")], b"", b"abc123").unwrap_err();
        assert!(error.contains("SHA-256"));
    }

    #[test]
    fn unrelated_files_are_refused_and_system_files_skipped() {
        assert_eq!(classify("info/refs"), PathUse::Publish);
        assert_eq!(classify("objects/.DS_Store"), PathUse::Skip);
        assert_eq!(
            classify(&format!("oci/blobs/sha256/{}", "a".repeat(64))),
            PathUse::Skip
        );
        assert!(matches!(classify("holiday.jpg"), PathUse::Refuse(_)));
    }

    #[test]
    fn the_root_is_found_when_a_parent_folder_was_chosen() {
        let nested = [
            "site/HEAD",
            "site/info/refs",
            "site/old/HEAD",
            "site/old/info/refs",
        ];
        assert_eq!(root_prefix(nested.into_iter()).as_deref(), Some("site/"));
        assert_eq!(
            root_prefix(["HEAD", "info/refs"].into_iter()).as_deref(),
            Some("")
        );
        assert_eq!(root_prefix(["a/info/refs"].into_iter()), None);
    }
}
