//! Reference resolution, tag listing, ancestry checks, SSHSIG signature
//! extraction, and reference updates for SHA-256 registry repositories.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, Result};

use super::{blocking, open, resolve_oid};

/// Resolve a revspec to the hex OID of the commit it names (peeling tags).
///
/// Equivalent to `git rev-parse <spec>^{commit}`.
///
/// # Errors
///
/// Returns an error if the spec does not resolve or does not peel to a commit.
pub async fn rev_parse_commit(repo_dir: &Path, spec: &str) -> Result<String> {
    let spec = spec.to_string();
    blocking(repo_dir, move |dir| {
        let repo = open(dir)?;
        let object = repo
            .revparse_single(&spec)
            .with_context(|| format!("resolving {spec}"))?;
        let commit = object
            .peel_to_commit()
            .with_context(|| format!("{spec} does not name a commit"))?;
        Ok(commit.id().to_string())
    })
    .await
}

/// Resolve a revspec to a raw hex OID without peeling.
///
/// Equivalent to `git rev-parse <spec>`.
///
/// # Errors
///
/// Returns an error if the spec does not resolve.
pub async fn rev_parse(repo_dir: &Path, spec: &str) -> Result<String> {
    let spec = spec.to_string();
    blocking(repo_dir, move |dir| rev_parse_blocking(dir, &spec)).await
}

/// Synchronous form of [`rev_parse`] for sync callers (tag-chain verification).
///
/// # Errors
///
/// Returns an error if the spec does not resolve.
pub fn rev_parse_blocking(repo_dir: &Path, spec: &str) -> Result<String> {
    let repo = open(repo_dir)?;
    let object = repo
        .revparse_single(spec)
        .with_context(|| format!("resolving {spec}"))?;
    Ok(object.id().to_string())
}

/// Read the raw body of the object named by `spec` (no `<type> <size>\0`
/// header). For a tag spec this is exactly `git cat-file -p <tag>` output.
///
/// # Errors
///
/// Returns an error if the spec does not resolve or the object cannot be read.
pub fn object_body_blocking(repo_dir: &Path, spec: &str) -> Result<Vec<u8>> {
    let repo = open(repo_dir)?;
    let object = repo
        .revparse_single(spec)
        .with_context(|| format!("resolving {spec}"))?;
    let odb = repo.odb().context("opening object database")?;
    let raw = odb
        .read(object.id())
        .with_context(|| format!("reading object {spec}"))?;
    Ok(raw.data().to_vec())
}

/// List all tag short-names in the repository (`git tag -l`).
///
/// # Errors
///
/// Returns an error if the tag references cannot be enumerated.
pub async fn tag_names(repo_dir: &Path) -> Result<Vec<String>> {
    blocking(repo_dir, |dir| {
        let repo = open(dir)?;
        let names = repo.tag_names(None).context("listing tags")?;
        let mut out = Vec::new();
        for name in names.iter() {
            if let Ok(Some(name)) = name {
                out.push(name.to_string());
            }
        }
        Ok(out)
    })
    .await
}

/// Hash and write a tag object, returning its hex OID.
///
/// Equivalent to `git hash-object -w -t tag --stdin`. The object is written
/// into the repository's object database so later resolution can reach it.
///
/// # Errors
///
/// Returns an error if the bytes cannot be written to the object database.
pub async fn hash_tag_object(repo_dir: &Path, bytes: &[u8]) -> Result<String> {
    let bytes = bytes.to_vec();
    blocking(repo_dir, move |dir| {
        let repo = open(dir)?;
        let odb = repo.odb().context("opening object database")?;
        let oid = odb
            .write(git2::ObjectType::Tag, &bytes)
            .context("writing tag object")?;
        Ok(oid.to_string())
    })
    .await
}

/// `true` when `descendant` is a strict descendant of `ancestor`, or they are
/// the same commit. Mirrors `git merge-base --is-ancestor <ancestor>
/// <descendant>` (used for fast-forward enforcement).
///
/// # Errors
///
/// Returns an error if either OID is malformed or the graph walk fails.
pub async fn is_ancestor(repo_dir: &Path, ancestor: &str, descendant: &str) -> Result<bool> {
    let ancestor = ancestor.to_string();
    let descendant = descendant.to_string();
    blocking(repo_dir, move |dir| {
        is_ancestor_blocking(dir, &ancestor, &descendant)
    })
    .await
}

/// Synchronous form of [`is_ancestor`] for sync callers (downgrade detection).
///
/// # Errors
///
/// Returns an error if either OID is malformed or the graph walk fails.
pub fn is_ancestor_blocking(repo_dir: &Path, ancestor: &str, descendant: &str) -> Result<bool> {
    let repo = open(repo_dir)?;
    let ancestor_oid = resolve_oid(&repo, ancestor)?;
    let descendant_oid = resolve_oid(&repo, descendant)?;
    if ancestor_oid == descendant_oid {
        return Ok(true);
    }
    repo.graph_descendant_of(descendant_oid, ancestor_oid)
        .with_context(|| format!("checking ancestry of {ancestor}..{descendant}"))
}

/// Map every semver-parseable tag's annotated tag-object OID to its version.
///
/// Lightweight tags (which have no tag object) are skipped.
///
/// # Errors
///
/// Returns an error if tags cannot be listed.
pub async fn semver_tag_object_map(repo_dir: &Path) -> Result<BTreeMap<String, semver::Version>> {
    blocking(repo_dir, semver_tag_object_map_blocking).await
}

/// Synchronous form of [`semver_tag_object_map`] for sync callers.
///
/// Lightweight tags (which have no tag object) are skipped.
///
/// # Errors
///
/// Returns an error if the repository cannot be opened or tags cannot be listed.
pub fn semver_tag_object_map_blocking(
    repo_dir: &Path,
) -> Result<BTreeMap<String, semver::Version>> {
    let repo = open(repo_dir)?;
    let names = repo.tag_names(None).context("listing tags")?;
    let mut map = BTreeMap::new();
    for name in names.iter() {
        let Ok(Some(name)) = name else {
            continue;
        };
        let Ok(version) = semver::Version::parse(name) else {
            continue;
        };
        let Ok(object) = repo.revparse_single(&format!("{name}^{{tag}}")) else {
            continue;
        };
        map.insert(object.id().to_string(), version);
    }
    Ok(map)
}

/// Extract the SSHSIG signature and signed payload of a commit.
///
/// Returns `(signature, signed_payload)` exactly as `git verify-commit`
/// computes them: the signature is the armored SSH signature block from the
/// commit's `gpgsig` header, and the payload is the commit object with that
/// header removed. Returns `None` if the commit carries no signature.
///
/// This is synchronous: the registry signature-verification path is sync, and
/// opening a bare repo plus reading one object is cheap.
///
/// # Errors
///
/// Returns an error if the commit OID cannot be resolved.
pub fn commit_signature(repo_dir: &Path, commit: &str) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
    let repo = open(repo_dir)?;
    let oid = resolve_oid(&repo, commit)?;
    // NOTE: git2's `extract_signature` returns NotFound for SHA-256 commits
    // (libgit2's experimental SHA-256 support does not implement it), so the
    // `gpgsig` header is parsed out of the raw commit object directly — the
    // same approach `tag_signature` uses for annotated tags.
    let odb = repo.odb().context("opening object database")?;
    let raw = odb
        .read(oid)
        .with_context(|| format!("reading commit object {commit}"))?;
    Ok(split_commit_signature(raw.data()))
}

/// Split a raw commit object into `(signature, signed_payload)`.
///
/// Mirrors how `git verify-commit` works: the signature is the value of the
/// `gpgsig` header (continuation lines de-indented by one space, yielding the
/// armored SSH signature), and the signed payload is the commit object with the
/// entire `gpgsig` header removed. Returns `None` if the commit is unsigned.
fn split_commit_signature(raw: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    // The header block ends at the first blank line; the message follows.
    let sep = find_subslice(raw, b"\n\n")?;
    let header = &raw[..sep];
    let rest = &raw[sep..]; // "\n\n" + message, preserved byte-for-byte

    let mut signed_header: Vec<u8> = Vec::new();
    let mut signature: Vec<u8> = Vec::new();
    let mut in_gpgsig = false;
    let mut found = false;
    let mut first_kept = true;

    for line in header.split(|&b| b == b'\n') {
        if in_gpgsig && line.first() == Some(&b' ') {
            // Continuation line of the gpgsig header: de-indent one space.
            signature.push(b'\n');
            signature.extend_from_slice(&line[1..]);
            continue;
        }
        in_gpgsig = false;
        // SHA-256 repos name the header `gpgsig-sha256`; SHA-1 repos use
        // `gpgsig`. The signed payload is the commit with the header removed
        // either way.
        if let Some(value) = line
            .strip_prefix(b"gpgsig-sha256 ")
            .or_else(|| line.strip_prefix(b"gpgsig "))
        {
            found = true;
            in_gpgsig = true;
            signature.extend_from_slice(value);
            continue;
        }
        if !first_kept {
            signed_header.push(b'\n');
        }
        signed_header.extend_from_slice(line);
        first_kept = false;
    }

    if !found {
        return None;
    }
    let mut signed = signed_header;
    signed.extend_from_slice(rest);
    Some((signature, signed))
}

/// Extract the SSHSIG signature and signed payload of an annotated tag.
///
/// Git appends the armored SSH signature to the tag object body; the signed
/// payload is the tag object up to (and excluding) the signature block.
/// Returns `None` if the tag is lightweight or unsigned.
///
/// # Errors
///
/// Returns an error if the tag does not resolve to a tag object.
pub fn tag_signature(repo_dir: &Path, tag: &str) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
    let repo = open(repo_dir)?;
    let object = repo
        .revparse_single(&format!("{tag}^{{tag}}"))
        .with_context(|| format!("resolving tag object {tag}"))?;
    let odb = repo.odb().context("opening object database")?;
    let raw = odb
        .read(object.id())
        .with_context(|| format!("reading tag object {tag}"))?;
    Ok(split_tag_signature(raw.data()))
}

/// SSH signature armor markers used to split a signed tag object body.
const SSH_SIG_BEGIN: &[u8] = b"-----BEGIN SSH SIGNATURE-----";
const SSH_SIG_END: &[u8] = b"-----END SSH SIGNATURE-----";

/// Split a raw tag object into `(signature, signed_payload)`.
///
/// Mirrors git's tag verification: the signed payload is everything before the
/// armored signature block, and the signature is the block itself (through its
/// trailing newline). Returns `None` if no signature block is present.
fn split_tag_signature(raw: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let begin = find_subslice(raw, SSH_SIG_BEGIN)?;
    let end_marker = find_subslice(&raw[begin..], SSH_SIG_END)? + begin;
    let mut sig_end = end_marker + SSH_SIG_END.len();
    if raw.get(sig_end) == Some(&b'\n') {
        sig_end += 1;
    }
    let payload = raw[..begin].to_vec();
    let signature = raw[begin..sig_end].to_vec();
    Some((signature, payload))
}

/// Find the first occurrence of `needle` in `haystack`.
fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Local refs the smart fetch writes; re-exported for the dumb-HTTP path so
/// both transports land fetched refs in the same place.
///
/// # Errors
///
/// Returns an error if `repo_dir` cannot be opened, `oid_hex` does not resolve
/// to an object ID in the repository, or creating or updating `refname` fails.
pub fn set_reference(repo_dir: &Path, refname: &str, oid_hex: &str) -> Result<()> {
    let repo = open(repo_dir)?;
    let oid = resolve_oid(&repo, oid_hex)?;
    repo.reference(refname, oid, true, "apm dumb-http fetch")
        .with_context(|| format!("writing ref {refname}"))?;
    Ok(())
}
