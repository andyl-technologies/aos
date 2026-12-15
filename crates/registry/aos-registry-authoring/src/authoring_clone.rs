//! Authoring registry lifecycle operations, SHA-256 clone materialization, and local Git inspection.

use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail};
use aos_cli_ui::output::{OutputMode, Printer};
use aos_registry_client::cli_presentation::{self, RegistryCliMode};
use aos_registry_client::config;
use aos_registry_client::consumer_ops::RegistryAddRequest;
use aos_registry_format::consumer::validate_registry_name;
use aos_registry_format::url_scheme::{is_http_or_https_url, strip_url_scheme_prefix};

use crate::registry_ops;

/// `apr list` — print every configured registry (name, URL, priority,
/// transport, tracking mode, package count, sync state), plus any local
/// authoring clones that have no `registries.d/` entry.
///
/// # Errors
///
/// Returns an error if formatting or outputting registry status fails.
pub async fn registry_list(config: &config::ApmConfig, printer: &Printer) -> Result<()> {
    let configured_names: Vec<&str> = config
        .registries
        .iter()
        .map(|(cfg, _)| cfg.name.as_str())
        .collect();
    let local = registry_ops::local_registries(&config.scope.registries_path(), &configured_names);

    cli_presentation::registry_list(config, RegistryCliMode::Authoring, printer)?;
    if printer.mode() != OutputMode::Json {
        print_local_registries(&local, printer);
    }

    Ok(())
}

/// Print the `apr list` section for local clones that have no
/// `registries.d/` entry — typically registries authored with `apr create`,
/// which are otherwise invisible to consumer-side commands.
fn print_local_registries(local: &[registry_ops::LocalRegistry], printer: &Printer) {
    if local.is_empty() {
        return;
    }

    printer.header("Local registries (not configured):");
    printer.plain("");

    for reg in local {
        printer.header(&format!("  {}", reg.name));
        printer.kv("Path", &reg.path.display().to_string());
        if let Some(ref origin) = reg.origin {
            printer.kv("Remote", origin);
        }
        printer.kv("Packages", &reg.packages.to_string());
        printer.plain("");
    }

    printer.info(&format!(
        "Local registries are not used for installs until configured with `{} add <url>`.",
        aos_cli_ui::invocation::package_registry_command()
    ));
}

/// Adds a layered registry source and performs its initial refresh (plus
/// authoring clone materialization when invoked via `apr`).
///
/// # Errors
///
/// Returns an error for invalid source or tracking arguments, duplicate names,
/// invalid trust pins, configuration persistence failures, or authoring clone
/// failures. Initial metadata refresh failures are reported non-fatally while
/// retaining the new source configuration.
pub async fn registry_add(
    config: &config::ApmConfig,
    request: &RegistryAddRequest<'_>,
    printer: &Printer,
) -> Result<()> {
    cli_presentation::registry_add_with_hook(
        config,
        request,
        RegistryCliMode::Authoring,
        printer,
        |persisted| {
            materialize_authoring_clone(
                config,
                &persisted.name,
                request.url,
                request.branch,
                request.tag,
                request.commit,
                printer,
            )
        },
    )
    .await
}

/// Materializes the writable producer clone used by `apr add`.
fn materialize_authoring_clone(
    config: &config::ApmConfig,
    name: &str,
    url: &str,
    branch: Option<&str>,
    tag: Option<&str>,
    commit: Option<&str>,
    printer: &Printer,
) -> Result<()> {
    let clone_dir = config.scope.registries_path().join(name);
    if clone_dir.join(".git").is_dir() {
        return Ok(());
    }
    if clone_dir.exists() {
        fs::remove_dir_all(&clone_dir).with_context(|| {
            format!(
                "removing consumer metadata tree before cloning {}",
                clone_dir.display()
            )
        })?;
    }
    if let Some(parent) = clone_dir.parent() {
        fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    }

    let normalized = strip_url_scheme_prefix(url, "git+").unwrap_or(url);
    clone_authoring_registry(&clone_dir, normalized, branch, tag, commit)
        .with_context(|| format!("cloning registry '{name}' from {url}"))?;

    printer.info(&format!("Authoring clone ready at {}", clone_dir.display()));
    Ok(())
}

/// Clone `url` into `clone_dir` for authoring, then check out the requested
/// ref, using libgit2 for smart transports (local, `git://`, `ssh://`) and the
/// pure-Rust dumb-HTTP reader for static `http(s)://` origins.
fn clone_authoring_registry(
    clone_dir: &Path,
    url: &str,
    branch: Option<&str>,
    tag: Option<&str>,
    commit: Option<&str>,
) -> Result<()> {
    if is_http_or_https_url(url) {
        // libgit2 cannot read the static dumb-HTTP object tree; init locally
        // and fetch through the pure-Rust reader.
        let repo = init_sha256_authoring_repository(clone_dir)?;
        repo.remote("origin", url).context("adding origin remote")?;
        let refspecs = vec![
            "+refs/heads/*:refs/remotes/origin/*".to_string(),
            "+refs/tags/*:refs/tags/*".to_string(),
            // Capture the origin's default branch so a bare clone can check it
            // out, mirroring `RepoBuilder`/`git clone` on smart transports.
            "+HEAD:refs/remotes/origin/HEAD".to_string(),
        ];
        let dir = clone_dir.to_path_buf();
        let fetch_url = url.to_string();
        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(aos_registry_client::registry::repo::fetch(
                &dir, &fetch_url, &refspecs,
            ))
        })
        .context("fetching registry objects")?;

        // With no explicit ref, dumb-HTTP has no worktree checked out yet;
        // resolve and check out the origin's default branch.
        let default_branch;
        let effective_branch = if branch.is_none() && tag.is_none() && commit.is_none() {
            default_branch = default_remote_branch(&repo);
            default_branch.as_deref()
        } else {
            branch
        };
        return checkout_authoring_ref(&repo, effective_branch, tag, commit);
    }

    let mut callbacks = git2::RemoteCallbacks::new();
    callbacks.credentials(aos_registry_client::registry::repo::credentials);
    let mut fetch_options = git2::FetchOptions::new();
    fetch_options.remote_callbacks(callbacks);
    let mut builder = git2::build::RepoBuilder::new();
    builder.fetch_options(fetch_options);
    // RepoBuilder checks out the remote HEAD; only an explicit ref needs more.
    let repo = builder
        .clone(url, clone_dir)
        .with_context(|| format!("cloning {url}"))?;
    checkout_authoring_ref(&repo, branch, tag, commit)
}

/// Initializes the non-bare SHA-256 repository used by a producer clone.
pub(crate) fn init_sha256_authoring_repository(clone_dir: &Path) -> Result<git2::Repository> {
    let mut options = git2::RepositoryInitOptions::new();
    options.object_format(git2::ObjectFormat::Sha256);
    git2::Repository::init_opts(clone_dir, &options)
        .with_context(|| format!("initializing {}", clone_dir.display()))
}

/// Resolve the origin's default branch (the branch its `HEAD` points at) from
/// the fetched `refs/remotes/origin/*`, by matching the captured
/// `refs/remotes/origin/HEAD` object id. Returns `None` for an empty origin.
fn default_remote_branch(repo: &git2::Repository) -> Option<String> {
    let head_oid = repo.refname_to_id("refs/remotes/origin/HEAD").ok()?;
    let references = repo.references_glob("refs/remotes/origin/*").ok()?;
    for reference in references {
        let Ok(reference) = reference else { continue };
        let Ok(name) = reference.name() else { continue };
        if name.ends_with("/HEAD") {
            continue;
        }
        if reference.target() == Some(head_oid) {
            return name
                .strip_prefix("refs/remotes/origin/")
                .map(ToString::to_string);
        }
    }
    None
}

/// Check out the branch, tag, commit, or remote HEAD an authoring clone wants.
fn checkout_authoring_ref(
    repo: &git2::Repository,
    branch: Option<&str>,
    tag: Option<&str>,
    commit: Option<&str>,
) -> Result<()> {
    if let Some(branch) = branch {
        let remote_ref = format!("refs/remotes/origin/{branch}");
        let object = repo
            .revparse_single(&remote_ref)
            .with_context(|| format!("resolving origin/{branch}"))?;
        let target = object
            .peel_to_commit()
            .context("remote branch is not a commit")?;
        repo.branch(branch, &target, true)
            .with_context(|| format!("creating local branch '{branch}'"))?;
        repo.checkout_tree(&object, None)
            .with_context(|| format!("checking out '{branch}'"))?;
        repo.set_head(&format!("refs/heads/{branch}"))
            .with_context(|| format!("switching to '{branch}'"))?;
    } else if let Some(spec) = tag.or(commit) {
        let object = repo
            .revparse_single(spec)
            .with_context(|| format!("resolving '{spec}'"))?;
        let target = object.peel_to_commit().context("target is not a commit")?;
        repo.checkout_tree(&object, None)
            .with_context(|| format!("checking out '{spec}'"))?;
        repo.set_head_detached(target.id())
            .with_context(|| format!("detaching HEAD at '{spec}'"))?;
    }
    // No branch resolved (e.g. an empty origin): nothing to check out. For
    // smart transports `RepoBuilder` has already checked out the remote HEAD.
    Ok(())
}

/// Version-control summary of the git repository at or above `dir`: the short
/// `HEAD` commit, the branch name, and whether the working tree has
/// uncommitted tracked changes.
///
/// Reads through libgit2, so it works without the `git` CLI on `PATH`. Every
/// field degrades to `None`/`false` when it cannot be determined; this drives
/// the best-effort `aos describe` output.
pub fn local_git_info(dir: &Path) -> (Option<String>, Option<String>, bool) {
    let Ok(repo) = git2::Repository::discover(dir) else {
        return (None, None, false);
    };
    let head = repo.head().ok();
    let branch = head
        .as_ref()
        .and_then(|h| h.shorthand().ok())
        .map(ToString::to_string);
    let commit = head
        .as_ref()
        .and_then(|h| h.peel_to_commit().ok())
        .and_then(|c| {
            let short = c.as_object().short_id().ok()?;
            short.as_str().ok().map(ToString::to_string)
        });
    let mut opts = git2::StatusOptions::new();
    opts.include_untracked(false);
    let dirty = repo
        .statuses(Some(&mut opts))
        .map(|statuses| !statuses.is_empty())
        .unwrap_or(false);
    (commit, branch, dirty)
}

/// `apr remove` — delete a registry's config file, metadata cache, local
/// clone (unless `--keep-local`), and pinned trusted keys.
///
/// Refuses to delete an authoring clone with uncommitted or unpushed work
/// unless `--force` is passed. Installed packages are deliberately left
/// untouched; they become orphans visible via `apm orphans`.
///
/// # Errors
///
/// Returns an error if `name` is invalid or unknown, if an authoring clone has
/// uncommitted or unpushed work without `force`, or if deleting registry files
/// fails.
pub async fn registry_remove(
    config: &config::ApmConfig,
    name: &str,
    keep_local: bool,
    force: bool,
    printer: &Printer,
) -> Result<()> {
    validate_registry_name(name)?;
    let clone_dir = config.scope.registries_path().join(name);

    if config.find_registry(name).is_none() && !clone_dir.is_dir() {
        bail!("registry error: registry '{name}' not found");
    }

    if !keep_local
        && !force
        && let Some(reason) = registry_ops::authoring_clone_precious(&clone_dir)?
    {
        bail!(
            "registry error: registry '{name}' has a local authoring clone at {} with {reason}.\n\
             Push it first, keep it with --keep-local, or delete it anyway with --force.",
            clone_dir.display(),
        );
    }

    cli_presentation::registry_remove(config, name, keep_local, force, printer)
}

/// `apr enable|disable` — toggle whether a registry participates in
/// resolution and updates, while keeping its config, local clone, cache, and
/// trusted keys intact.
///
/// # Errors
///
/// Returns an error if `name` is invalid or not configured, or if updating the
/// registry configuration file fails.
pub async fn registry_set_enabled(
    config: &config::ApmConfig,
    name: &str,
    enabled: bool,
    printer: &Printer,
) -> Result<()> {
    cli_presentation::registry_set_enabled(config, name, enabled, printer)
}
