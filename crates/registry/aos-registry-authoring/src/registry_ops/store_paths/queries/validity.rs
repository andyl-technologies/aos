//! Validity-registration loading, parsing, and closure traversal for Nix store
//! paths.
//!
//! Records come from `nix-store --dump-db`, which prints Nix's stable
//! validity-registration format for each requested path:
//!
//! ```text
//! /nix/store/<hash>-<name>        store path
//! <64 lowercase hex digits>       SHA-256 NAR hash
//! <decimal>                       NAR size
//! /nix/store/<hash>-<name>.drv    deriver, or an empty line
//! <decimal>                       reference count
//! /nix/store/<hash>-<name>        one line per reference
//! ```

use std::collections::{BTreeSet, HashMap, HashSet};

use anyhow::{Context, Result, bail};
use aos_nix::run_nix_bounded;

use super::super::{
    MAX_NIX_QUERY_STDOUT_BYTES, MAX_NIX_STDERR_BYTES, NIX_QUERY_TIMEOUT, extract_hash, nix_command,
};
use super::run_concurrently;

/// Store paths read by one `nix-store --dump-db` invocation; small enough
/// that a release-sized closure spreads across every worker.
const RECORDS_PER_INVOCATION: usize = 512;

/// Immutable validity metadata for one store path.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::registry_ops) struct PathRecord {
    /// NAR hash in `nix-store --query --hash` form (`sha256:<nix32>`).
    pub(in crate::registry_ops) nar_hash: String,
    /// NAR serialization size in bytes.
    pub(in crate::registry_ops) nar_size: u64,
    /// Derivation recorded as the path's producer, when Nix knows it.
    pub(in crate::registry_ops) deriver: Option<String>,
    /// Direct references, including a self-reference, in Nix's order.
    pub(in crate::registry_ops) references: Vec<String>,
}

/// Returns direct reference hashes of `path` without its self-reference, in
/// the order `nix-store --query --references` prints them.
pub(super) fn direct_reference_hashes(
    records: &HashMap<String, PathRecord>,
    path: &str,
) -> Result<Vec<String>> {
    Ok(nix_ordered_references(records, path)?
        .into_iter()
        .filter(|reference| *reference != path)
        .map(|reference| extract_hash(reference).to_string())
        .collect())
}

/// Orders the direct references of `path` as `nix-store --query
/// --references` prints them.
///
/// Nix topologically sorts the reference set, self-reference included, with
/// a depth-first search that visits set members, and each member's own
/// references within the set, in store-path order. It prints the post-order,
/// so a reference always follows the references it depends on. Package
/// metadata records this order, so it is reproduced exactly.
fn nix_ordered_references<'a>(
    records: &'a HashMap<String, PathRecord>,
    path: &str,
) -> Result<Vec<&'a str>> {
    let record = records
        .get(path)
        .with_context(|| format!("no store metadata loaded for {path}"))?;
    let members = record
        .references
        .iter()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    // A member's references within the set, excluding itself, in path order.
    let children = |member: &str| -> Result<Vec<&'a str>> {
        let record = records
            .get(member)
            .with_context(|| format!("no store metadata loaded for {member}"))?;
        Ok(record
            .references
            .iter()
            .map(String::as_str)
            .filter(|child| *child != member && members.contains(child))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect())
    };

    let mut visited = HashSet::new();
    let mut ordered = Vec::with_capacity(members.len());
    for &start in &members {
        if !visited.insert(start) {
            continue;
        }
        // Each frame holds a member, its children, and the next child index.
        let mut stack = vec![(start, children(start)?, 0_usize)];
        while let Some((member, member_children, next)) = stack.last_mut() {
            let member = *member;
            match member_children.get(*next).copied() {
                Some(child) => {
                    *next += 1;
                    if visited.insert(child) {
                        stack.push((child, children(child)?, 0));
                    }
                }
                None => {
                    stack.pop();
                    ordered.push(member);
                }
            }
        }
    }
    Ok(ordered)
}

/// Returns the sorted closure of `root` from already loaded records.
pub(super) fn closure_of<'a>(
    records: &'a HashMap<String, PathRecord>,
    root: &str,
) -> Result<BTreeSet<&'a str>> {
    let (root, _) = records
        .get_key_value(root)
        .with_context(|| format!("no store metadata loaded for {root}"))?;
    let mut closure = BTreeSet::from([root.as_str()]);
    let mut stack = vec![root.as_str()];

    while let Some(path) = stack.pop() {
        let record = records
            .get(path)
            .with_context(|| format!("no store metadata loaded for {path}"))?;
        for reference in &record.references {
            let (reference, _) = records.get_key_value(reference).with_context(|| {
                format!("store metadata for {path} references unloaded path {reference}")
            })?;
            if closure.insert(reference.as_str()) {
                stack.push(reference.as_str());
            }
        }
    }

    Ok(closure)
}

/// Reads validity records for `paths` with concurrent `--dump-db` calls.
pub(super) fn dump_records_concurrently(paths: &[String]) -> Result<HashMap<String, PathRecord>> {
    let chunks = paths.chunks(RECORDS_PER_INVOCATION).collect::<Vec<_>>();
    let results = run_concurrently(&chunks, |chunk| dump_records(chunk));

    let mut records = HashMap::with_capacity(paths.len());
    for result in results {
        records.extend(result?);
    }
    Ok(records)
}

/// Reads validity records for one bounded set of paths.
fn dump_records(paths: &[String]) -> Result<Vec<(String, PathRecord)>> {
    let mut command = nix_command("nix-store")?;
    command.arg("--dump-db").args(paths);
    let output = run_nix_bounded(
        command,
        Some(NIX_QUERY_TIMEOUT),
        MAX_NIX_QUERY_STDOUT_BYTES,
        MAX_NIX_STDERR_BYTES,
        "running nix-store --dump-db",
    )?;
    if !output.status.success() {
        bail!(
            "nix-store --dump-db failed for {} path(s): {}",
            paths.len(),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }

    let stdout =
        String::from_utf8(output.stdout).context("nix-store --dump-db output is not UTF-8")?;
    let records = parse_validity_registrations(&stdout)?;

    // Nix prints one record per argument in argument order, naming each by
    // its canonical store path. Requiring that exact correspondence prevents
    // a record from being bound to another path, and rejects symlinks or
    // subpaths that would otherwise alias a store object.
    let returned = records.iter().map(|(path, _)| path.as_str());
    if !returned.eq(paths.iter().map(String::as_str)) {
        bail!(
            "nix-store --dump-db returned {} record(s) that do not name the {} requested \
             canonical store path(s)",
            records.len(),
            paths.len()
        );
    }
    Ok(records)
}

/// Parses Nix's validity-registration text into path records.
pub(super) fn parse_validity_registrations(text: &str) -> Result<Vec<(String, PathRecord)>> {
    let mut lines = text.lines();
    let mut records = Vec::new();

    while let Some(path) = lines.next() {
        if path.is_empty() {
            bail!("validity registration contains an empty store path line");
        }
        let mut field = |name: &str| {
            lines
                .next()
                .with_context(|| format!("validity registration for {path} lacks its {name}"))
        };

        let nar_hash = nix32_nar_hash(field("NAR hash")?)
            .with_context(|| format!("parsing NAR hash of {path}"))?;
        let nar_size = field("NAR size")?
            .parse::<u64>()
            .with_context(|| format!("parsing NAR size of {path}"))?;
        let deriver = Some(field("deriver")?)
            .filter(|deriver| !deriver.is_empty())
            .map(str::to_string);
        let reference_count = field("reference count")?
            .parse::<usize>()
            .with_context(|| format!("parsing reference count of {path}"))?;
        let references = (0..reference_count)
            .map(|_| field("reference").map(str::to_string))
            .collect::<Result<Vec<_>>>()?;
        if references.iter().any(String::is_empty) {
            bail!("validity registration for {path} contains an empty reference");
        }

        records.push((
            path.to_string(),
            PathRecord {
                nar_hash,
                nar_size,
                deriver,
                references,
            },
        ));
    }

    Ok(records)
}

/// Converts a base-16 SHA-256 NAR hash to `nix-store --query --hash` form.
pub(super) fn nix32_nar_hash(base16: &str) -> Result<String> {
    if base16.len() != 64 {
        bail!("expected a base-16 SHA-256 digest, found {base16:?}");
    }
    let digest = aos_core::Sha256Digest::parse_nix_hash(&format!("sha256:{base16}"))
        .with_context(|| format!("expected a base-16 SHA-256 digest, found {base16:?}"))?;
    Ok(digest.to_nix32_prefixed())
}
