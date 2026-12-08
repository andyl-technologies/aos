//! Reference resolution, ancestry queries, tag listing, and ref updates.

use std::path::Path;

use anyhow::{Context, Result};
use aos_registry_client::dry_run;
use git2::Repository;

use super::{RefEntry, open_repo};

/// Resolves a Git revision specifier to its object ID hex string.
pub(in crate::registry_ops) fn rev_parse_oid(dir: &Path, spec: &str) -> Result<String> {
    let repo = open_repo(dir)?;
    let object = repo
        .revparse_single(spec)
        .with_context(|| format!("resolving revision '{spec}'"))?;
    Ok(object.id().to_string())
}

/// Resolves a Git revision specifier to its object ID if it exists.
pub(in crate::registry_ops) fn rev_parse_optional(dir: &Path, spec: &str) -> Result<Option<String>> {
    let repo = open_repo(dir)?;
    Ok(repo
        .revparse_single(spec)
        .ok()
        .map(|object| object.id().to_string()))
}

/// Resolves a Git revision specifier and peels it to its commit OID hex string.
pub(in crate::registry_ops) fn resolve_commit_oid(dir: &Path, spec: &str) -> Result<String> {
    let repo = open_repo(dir)?;
    let object = repo
        .revparse_single(spec)
        .with_context(|| format!("resolving revision '{spec}'"))?;
    let commit = object
        .peel_to_commit()
        .with_context(|| format!("peeling '{spec}' to a commit"))?;
    Ok(commit.id().to_string())
}

/// Reports whether `spec` resolves to a Git object in `dir`.
pub(in crate::registry_ops) fn ref_exists(dir: &Path, spec: &str) -> Result<bool> {
    Ok(rev_parse_optional(dir, spec)?.is_some())
}

/// Returns the shorthand name of the checked-out branch, or `"HEAD"` when detached/unborn.
pub(in crate::registry_ops) fn current_git_branch(dir: &Path) -> Result<String> {
    let repo = open_repo(dir)?;
    Ok(match repo.head() {
        Ok(head) => head.shorthand().unwrap_or("HEAD").to_string(),
        Err(_) => "HEAD".to_string(),
    })
}

/// Returns the short name (`origin/main`) of the current branch's upstream, if set.
pub(in crate::registry_ops) fn upstream_branch(dir: &Path) -> Result<Option<String>> {
    let repo = open_repo(dir)?;
    let Ok(head) = repo.head() else {
        return Ok(None);
    };
    if !head.is_branch() {
        return Ok(None);
    }
    let branch = git2::Branch::wrap(head);
    let Ok(upstream) = branch.upstream() else {
        return Ok(None);
    };
    Ok(upstream.name().ok().flatten().map(ToString::to_string))
}

/// Reports whether `ancestor` is reachable from `descendant` (or equal to it).
pub(in crate::registry_ops) fn is_ancestor(
    dir: &Path,
    ancestor: &str,
    descendant: &str,
) -> Result<bool> {
    let repo = open_repo(dir)?;
    let resolve = |spec: &str| -> Result<git2::Oid> {
        Ok(repo
            .revparse_single(spec)
            .with_context(|| format!("resolving {spec}"))?
            .peel_to_commit()
            .with_context(|| format!("{spec} is not a commit"))?
            .id())
    };
    let ancestor_oid = resolve(ancestor)?;
    let descendant_oid = resolve(descendant)?;
    Ok(ancestor_oid == descendant_oid
        || repo
            .graph_descendant_of(descendant_oid, ancestor_oid)
            .unwrap_or(false))
}

/// Counts commits reachable from any local branch but from no remote-tracking ref.
pub(in crate::registry_ops) fn unpushed_commit_count(dir: &Path) -> Result<u64> {
    let repo = open_repo(dir)?;
    let mut walk = repo.revwalk().context("creating revwalk")?;
    for item in repo
        .branches(Some(git2::BranchType::Local))
        .context("listing branches")?
    {
        let (branch, _) = item?;
        if let Some(oid) = branch.get().target() {
            let _ = walk.push(oid);
        }
    }
    for reference in repo
        .references_glob("refs/remotes/**")
        .context("listing remote refs")?
    {
        if let Some(oid) = reference?.target() {
            let _ = walk.hide(oid);
        }
    }
    let count = walk.filter_map(std::result::Result::ok).count();
    Ok(u64::try_from(count).unwrap_or(u64::MAX))
}

/// Lists all tag names in the repository.
pub(in crate::registry_ops) fn tag_names(dir: &Path) -> Result<Vec<String>> {
    let repo = open_repo(dir)?;
    let names = repo.tag_names(None).context("listing tags")?;
    Ok(names
        .iter()
        .flatten()
        .flatten()
        .map(ToString::to_string)
        .collect())
}

/// Points `refname` directly at the object resolved by `target_spec`.
pub(in crate::registry_ops) fn update_ref(
    dir: &Path,
    refname: &str,
    target_spec: &str,
) -> Result<()> {
    dry_run::refuse_mutation("update a git reference")?;
    let repo = open_repo(dir)?;
    let target = repo
        .revparse_single(target_spec)
        .with_context(|| format!("resolving {target_spec}"))?
        .id();
    repo.reference(refname, target, true, "apr update-ref")
        .with_context(|| format!("updating ref {refname}"))?;
    Ok(())
}

/// Lists references under any of `prefixes`, sorted ascending by full refname.
pub(in crate::registry_ops) fn list_refs(dir: &Path, prefixes: &[&str]) -> Result<Vec<RefEntry>> {
    let repo = open_repo(dir)?;
    let mut entries = Vec::new();
    for reference in repo.references().context("listing references")? {
        let reference = reference?;
        let Ok(name) = reference.name() else {
            continue;
        };
        let under_prefix = prefixes.iter().any(|pattern| {
            let prefix = pattern.trim_end_matches('/');
            name == prefix || name.starts_with(&format!("{prefix}/"))
        });
        if !under_prefix {
            continue;
        }
        let Some(oid) = reference
            .target()
            .or_else(|| reference.resolve().ok().and_then(|resolved| resolved.target()))
        else {
            continue;
        };
        // git shortens `refs/remotes/<remote>/HEAD` to just `<remote>`;
        // git2's `shorthand` keeps the trailing `/HEAD`.
        let short_name = name
            .strip_prefix("refs/remotes/")
            .and_then(|rest| rest.strip_suffix("/HEAD"))
            .unwrap_or_else(|| reference.shorthand().unwrap_or(name))
            .to_string();
        let subject = ref_subject(&repo, oid);
        entries.push(RefEntry {
            refname: name.to_string(),
            short_name,
            oid: oid.to_string(),
            subject,
        });
    }
    entries.sort_by(|a, b| a.refname.cmp(&b.refname));
    Ok(entries)
}

/// Extracts the first line of the commit or annotated tag message at `oid`.
fn ref_subject(repo: &Repository, oid: git2::Oid) -> String {
    let Ok(object) = repo.find_object(oid, None) else {
        return String::new();
    };
    if let Some(tag) = object.as_tag() {
        return first_line(tag.message().ok().flatten());
    }
    match object.peel_to_commit() {
        Ok(commit) => first_line(commit.message().ok()),
        Err(_) => String::new(),
    }
}

/// Returns the trimmed first line of an optional message.
fn first_line(message: Option<&str>) -> String {
    message
        .unwrap_or_default()
        .lines()
        .next()
        .unwrap_or_default()
        .trim()
        .to_string()
}
