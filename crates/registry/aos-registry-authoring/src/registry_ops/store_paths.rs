//! Nix store introspection, release-policy checks, and realisation graph publication.

use crate::registry::store::{
    self, DepEdge, NarBytes, Realisation, StoreGraphBatch, UpsertOutcome,
};
use anyhow::{Context, Result, bail};
use aos_cli_ui::output::Printer;
use aos_nix::{configure_aos_nix_store, run_nix_bounded};
use aos_registry_format::consumer::{package_name_bucket, validate_platform_name};
use aos_registry_format::platform::native_platform;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::process::Command;
use std::time::Duration;

pub(in crate::registry_ops) const NIX_QUERY_TIMEOUT: Duration = Duration::from_secs(300);
pub(in crate::registry_ops) const MAX_NIX_QUERY_STDOUT_BYTES: usize = 64 * 1024 * 1024;
pub(in crate::registry_ops) const MAX_NIX_STDERR_BYTES: usize = 256 * 1024;

/// Builds a `nix`/`nix-store` command for the selected AOS store.
pub(in crate::registry_ops) fn nix_command(program: &str) -> Result<Command> {
    let mut command = Command::new(program);
    configure_aos_nix_store(&mut command)?;
    #[cfg(test)]
    for (source, target) in [
        ("AOS_TEST_ABILITY_NIX_STORE_DIR", "NIX_STORE_DIR"),
        ("AOS_TEST_ABILITY_NIX_STATE_DIR", "NIX_STATE_DIR"),
        ("AOS_TEST_ABILITY_NIX_LOG_DIR", "NIX_LOG_DIR"),
        ("AOS_TEST_ABILITY_NIX_REMOTE", "NIX_REMOTE"),
    ] {
        if let Some(value) = std::env::var_os(source) {
            command.env(target, value);
        }
    }
    Ok(command)
}

/// Parse a Nix store path into (name, version).
///
/// Format: `/nix/store/{hash}-{name}-{version}`
pub(in crate::registry_ops) fn parse_store_path(store_path: &str) -> (String, String) {
    let name_version = aos_core::store_path::split_entry_unvalidated(store_path)
        .map(|(_, name)| name)
        .unwrap_or_else(|| aos_core::store_path::basename(store_path));
    let (name, version) = aos_core::store_path::split_name_version(name_version);
    (name.to_string(), version.unwrap_or("0.0.0").to_string())
}

/// Get the first letter of a name for directory bucketing.
pub(in crate::registry_ops) fn first_letter(name: &str) -> String {
    package_name_bucket(name)
}

/// Runs one stable `nix-store --query` operation for the supplied paths.
fn nix_store_query(query: &str, store_paths: &[&str]) -> Result<Vec<String>> {
    let mut command = nix_command("nix-store")?;
    command.args(["--query", query]).args(store_paths);
    let output = run_nix_bounded(
        command,
        Some(NIX_QUERY_TIMEOUT),
        MAX_NIX_QUERY_STDOUT_BYTES,
        MAX_NIX_STDERR_BYTES,
        &format!("running nix-store --query {query}"),
    )?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!(
            "nix-store --query {query} failed for {}: {}",
            store_paths.join(", "),
            stderr.trim()
        );
    }

    Ok(String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_string)
        .collect())
}

/// Parses ordered NAR sizes returned for an ordered set of store paths.
fn parse_nar_sizes(store_paths: &[String]) -> Result<Vec<u64>> {
    let paths: Vec<&str> = store_paths.iter().map(String::as_str).collect();
    let values = nix_store_query("--size", &paths)?;
    if values.len() != store_paths.len() {
        bail!(
            "nix-store --query --size returned {} values for {} paths",
            values.len(),
            store_paths.len()
        );
    }

    values
        .iter()
        .zip(store_paths)
        .map(|(value, path)| {
            value
                .parse::<u64>()
                .with_context(|| format!("parsing NAR size {value:?} for {path}"))
        })
        .collect()
}

/// Return metadata for the derivation that produced `store_path`, if known.
pub(in crate::registry_ops) fn introspect_deriver(
    store: &StoreQueries,
    store_path: &str,
) -> Result<Option<StorePathInfo>> {
    let Some(deriver) = local_deriver(store, store_path)? else {
        return Ok(None);
    };

    store
        .introspect(&deriver)
        .with_context(|| format!("introspecting source derivation {deriver}"))
        .map(Some)
}

/// Returns the recorded deriver of `store_path` when it is present locally in
/// the same store directory.
pub(in crate::registry_ops) fn local_deriver(
    store: &StoreQueries,
    store_path: &str,
) -> Result<Option<String>> {
    let deriver = store
        .record(store_path)
        .with_context(|| format!("querying deriver for {store_path}"))?
        .deriver;
    let Some(store_dir) = store_dir_from_store_path(store_path) else {
        return Ok(None);
    };
    let Some(deriver) = deriver else {
        return Ok(None);
    };
    if store_dir_from_store_path(&deriver) != Some(store_dir) || !Path::new(&deriver).exists() {
        return Ok(None);
    }
    Ok(Some(deriver))
}

/// Return the store directory portion of a Nix store path.
pub(in crate::registry_ops) fn store_dir_from_store_path(path: &str) -> Option<&str> {
    aos_core::store_path::StorePathRef::parse_any_dir(path.trim_end_matches('/'))
        .ok()
        .map(|parsed| parsed.store_dir)
}

/// Metadata returned by `nix-store --query` for a single store path.
#[derive(Debug)]
pub(in crate::registry_ops) struct StorePathInfo {
    pub(in crate::registry_ops) path: String,
    pub(in crate::registry_ops) nar_hash: String,
    pub(in crate::registry_ops) nar_size: u64,
    pub(in crate::registry_ops) references: Vec<String>,
    pub(in crate::registry_ops) closure_size: u64,
}

pub(in crate::registry_ops) const RELEASE_POLICY_RELATIVE_PATH: &str =
    "nix-support/aos-release-policy";

pub(in crate::registry_ops) const TARGET_PLATFORM_RELATIVE_PATH: &str =
    "nix-support/aos-target-platform";

/// Reads an optional regular-file metadata entry beneath a Nix store output.
///
/// Single-file Nix store outputs (such as standalone executables or scripts)
/// cannot hold a `nix-support/` directory. Opening a path beneath a regular
/// file fails with `ENOTDIR`, so non-directory store paths report `Ok(None)`
/// while still failing closed on unreadable or malformed entries inside
/// directory outputs.
fn read_store_metadata_optional(
    store_path: &Path,
    relative_path: &str,
    max_bytes: usize,
) -> Result<Option<String>> {
    match std::fs::metadata(store_path) {
        Ok(metadata) if !metadata.is_dir() => return Ok(None),
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error)
                .with_context(|| format!("inspecting store path {}", store_path.display()));
        }
    }

    let path = store_path.join(relative_path);
    crate::fs_io::read_bounded_utf8_optional_follow(&path, max_bytes)
}

/// Resolves the platform a store output is published for.
///
/// New AOS derivations stamp their canonical target platform in
/// `nix-support/aos-target-platform`. An explicit producer override must agree
/// with that stamp, preventing a Linux-hosted Darwin cross build from being
/// mislabeled in registry metadata. Outputs created before the stamp existed
/// retain the native-platform default.
pub(in crate::registry_ops) fn resolve_publish_platform(
    store_path: &str,
    platform_override: Option<&str>,
) -> Result<String> {
    const MAX_MARKER_BYTES: usize = 64 * 1024;
    let store_root = Path::new(store_path);
    let marker = store_root.join(TARGET_PLATFORM_RELATIVE_PATH);
    let stamped = if let Some(raw) =
        read_store_metadata_optional(store_root, TARGET_PLATFORM_RELATIVE_PATH, MAX_MARKER_BYTES)
            .with_context(|| format!("reading target platform marker {}", marker.display()))?
    {
        let platform = raw.trim().to_string();
        validate_platform_name(&platform)
            .with_context(|| format!("invalid target platform marker {}", marker.display()))?;
        Some(platform)
    } else {
        None
    };

    if let Some(platform_override) = platform_override {
        validate_platform_name(platform_override)?;
        if let Some(stamped) = stamped.as_deref()
            && stamped != platform_override
        {
            bail!(
                "--platform '{platform_override}' disagrees with target platform marker '{stamped}' in {}",
                marker.display()
            );
        }
        return Ok(platform_override.to_string());
    }

    Ok(stamped.unwrap_or_else(native_platform))
}

/// Enforces package-authored restrictions on publishing a store-path root.
///
/// Roots whose complete runtime closure contains no AOS release-policy file
/// retain the generic publication behavior. When any closure member is marked
/// internal, an indexed policy on the aggregate root must directly reference
/// that exact component and its identity-matched corresponding-source companion
/// so static cache generation cannot omit either artifact.
fn read_release_policy(store_path: &Path) -> Result<Option<BTreeMap<String, String>>> {
    const MAX_POLICY_BYTES: usize = 256 * 1024;
    let policy_path = store_path.join(RELEASE_POLICY_RELATIVE_PATH);
    let Some(policy_text) =
        read_store_metadata_optional(store_path, RELEASE_POLICY_RELATIVE_PATH, MAX_POLICY_BYTES)
            .with_context(|| format!("reading release policy {}", policy_path.display()))?
    else {
        return Ok(None);
    };
    let mut policy = BTreeMap::new();
    for (index, line) in policy_text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = line.split_once('=').ok_or_else(|| {
            anyhow::anyhow!(
                "malformed release policy {} line {}",
                policy_path.display(),
                index + 1
            )
        })?;
        if key.is_empty()
            || value.is_empty()
            || policy.insert(key.to_owned(), value.to_owned()).is_some()
        {
            bail!(
                "malformed or duplicate field in release policy {} line {}",
                policy_path.display(),
                index + 1
            );
        }
    }
    if policy.get("policy_version").map(String::as_str) != Some("1") {
        bail!(
            "unsupported or missing policy_version in {}",
            policy_path.display()
        );
    }
    Ok(Some(policy))
}

pub(in crate::registry_ops) fn validate_store_path_release_policy(
    store: &StoreQueries,
    info: &StorePathInfo,
) -> Result<()> {
    let closure_paths = store.closure(&info.path)?;
    validate_store_path_release_policy_in_closure(info, &closure_paths)
}

/// Validates release policy for one package publication root over the union of
/// its own closure and every co-retained native root (runtime dependencies,
/// outputs, module sources, and companions).
///
/// Standalone publication roots still call [`validate_store_path_release_policy`].
/// Evaluating the deduplicated union closure against `publication_root` lets a
/// validated `aggregate-release-root` package retain its internal runtime
/// dependencies while still failing closed if `publication_root` lacks an
/// aggregate policy or if any co-retained root introduces a restricted
/// component not paired by `publication_root`.
///
/// # Errors
/// Returns an error if any closure query fails or if the combined closure
/// contains a restricted internal component not validly paired by
/// `publication_root`.
pub(in crate::registry_ops) fn validate_package_release_policy_for_roots(
    store: &StoreQueries,
    publication_root: &StorePathInfo,
    roots: &[String],
) -> Result<()> {
    let mut closures = Vec::with_capacity(roots.len() + 1);
    closures.push(store.closure(&publication_root.path)?);
    for root in roots {
        closures.push(store.closure(root)?);
    }
    validate_package_release_policy_in_closures(publication_root, &closures)
}

fn validate_package_release_policy_in_closures(
    publication_root: &StorePathInfo,
    closures: &[Vec<String>],
) -> Result<()> {
    let union_closure = closures
        .iter()
        .flat_map(|closure| closure.iter().cloned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    validate_store_path_release_policy_in_closure(publication_root, &union_closure)
}

fn validate_store_path_release_policy_in_closure(
    info: &StorePathInfo,
    closure_paths: &[String],
) -> Result<()> {
    let mut restricted = Vec::new();
    for member in closure_paths {
        let member_path = Path::new(member);
        let Some(policy) = read_release_policy(member_path)? else {
            continue;
        };
        match policy.get("standalone_release").map(String::as_str) {
            Some("false") => {
                if policy.get("artifact_role").map(String::as_str) != Some("internal-component") {
                    bail!("restricted closure member {member} has an invalid artifact_role");
                }
                let identity = policy.get("corresponding_source_identity").ok_or_else(|| {
                    anyhow::anyhow!(
                        "restricted closure member {member} lacks corresponding_source_identity"
                    )
                })?;
                restricted.push((member.clone(), identity.clone()));
            }
            Some("true") => {}
            _ => bail!("release policy for {member} must set standalone_release=true or false"),
        }
    }
    if restricted.is_empty() {
        return Ok(());
    }

    let root_path = Path::new(&info.path);
    let root_policy = read_release_policy(root_path)?.ok_or_else(|| {
        anyhow::anyhow!(
            "publication root {} contains restricted internal component(s) but has no aggregate release policy",
            info.path
        )
    })?;
    if root_policy.get("standalone_release").map(String::as_str) != Some("true")
        || root_policy.get("artifact_role").map(String::as_str) != Some("aggregate-release-root")
    {
        bail!(
            "publication root {} contains restricted internal component(s) but is not an aggregate release root",
            info.path
        );
    }
    let pair_count: usize = root_policy
        .get("pair_count")
        .ok_or_else(|| anyhow::anyhow!("aggregate release policy lacks pair_count"))?
        .parse()
        .context("parsing aggregate release policy pair_count")?;
    if pair_count != restricted.len() {
        bail!(
            "aggregate release policy declares {pair_count} pair(s), but closure contains {} restricted component(s)",
            restricted.len()
        );
    }
    let mut paired_members = HashSet::new();
    for index in 1..=pair_count {
        let component_field = format!("pair_{index}_component_path");
        let source_field = format!("pair_{index}_corresponding_source_path");
        let identity_field = format!("pair_{index}_identity");
        let component_path = root_policy
            .get(&component_field)
            .ok_or_else(|| anyhow::anyhow!("aggregate release policy lacks {component_field}"))?;
        let source_path = root_policy
            .get(&source_field)
            .ok_or_else(|| anyhow::anyhow!("aggregate release policy lacks {source_field}"))?;
        let identity = root_policy
            .get(&identity_field)
            .ok_or_else(|| anyhow::anyhow!("aggregate release policy lacks {identity_field}"))?;
        if !paired_members.insert(component_path.as_str()) {
            bail!("aggregate release policy repeats restricted member `{component_path}`");
        }
        if !restricted.iter().any(|(member, required_identity)| {
            member == component_path && required_identity == identity
        }) {
            bail!(
                "aggregate release policy pair {index} does not match a restricted closure member and identity"
            );
        }
        for (field, required_path) in [
            (component_field.as_str(), component_path.as_str()),
            (source_field.as_str(), source_path.as_str()),
        ] {
            if !Path::new(required_path).exists() {
                bail!("aggregate release policy names missing {field} `{required_path}`");
            }
            let required_hash = extract_hash(required_path);
            if !info
                .references
                .iter()
                .any(|reference| reference == required_hash)
            {
                bail!(
                    "release root {} does not directly retain {field} `{required_path}`; refusing publication",
                    info.path
                );
            }
        }
        const MAX_SOURCE_INFO_BYTES: usize = 256 * 1024;
        let source_info = crate::fs_io::read_bounded_utf8_follow(
            &Path::new(source_path).join("nix-support/aos-corresponding-source-info"),
            MAX_SOURCE_INFO_BYTES,
        )
        .with_context(|| format!("reading corresponding-source identity from {source_path}"))?;
        if !source_info
            .lines()
            .any(|line| line == format!("build_id={identity}"))
        {
            bail!(
                "corresponding source `{source_path}` does not match restricted component identity `{identity}`"
            );
        }
    }
    Ok(())
}

/// Extract the store path hash from a full store path.
pub(in crate::registry_ops) fn extract_hash(store_path: &str) -> &str {
    let basename = store_path.rsplit('/').next().unwrap_or(store_path);
    basename.split('-').next().unwrap_or(basename)
}

/// Per-member NAR metadata for a runtime closure.
pub(in crate::registry_ops) struct ClosureMemberNar {
    pub(in crate::registry_ops) path: String,
    pub(in crate::registry_ops) nar_hash: String,
    pub(in crate::registry_ops) nar_size: u64,
}

/// Introspects every member of a store path's runtime closure.
pub(in crate::registry_ops) fn introspect_closure_nars(
    store_path: &str,
) -> Result<Vec<ClosureMemberNar>> {
    let paths = nix_store_query("--requisites", &[store_path])?;
    if paths.is_empty() {
        bail!("nix-store --query --requisites returned no closure members for {store_path}");
    }

    // nix-store emits one result for each input path in positional order.
    // Validate the cardinality before associating metadata with paths so an
    // incomplete query can never produce a plausible but incorrect manifest.
    let path_refs: Vec<&str> = paths.iter().map(String::as_str).collect();
    let hashes = nix_store_query("--hash", &path_refs)?;
    let sizes = parse_nar_sizes(&paths)?;
    if hashes.len() != paths.len() {
        bail!(
            "nix-store --query --hash returned {} values for {} closure members",
            hashes.len(),
            paths.len()
        );
    }

    Ok(paths
        .into_iter()
        .zip(hashes)
        .zip(sizes)
        .map(|((path, nar_hash), nar_size)| ClosureMemberNar {
            path,
            nar_hash,
            nar_size,
        })
        .collect())
}

/// Run `nix store make-content-addressed --json` over a closure root and
/// return the input-addressed → content-addressed store-path-hash map it
/// reports.
///
/// Nix rewrites the root's whole closure, realising CA paths in the local
/// store as a side effect, but reports a rewrite only for the requested root.
/// The root's own record therefore carries its CA realisation, while closure
/// members and dependency pins stay input-addressed unless a member is
/// published as a root itself.
fn make_content_addressed(store_path: &str) -> Result<HashMap<String, String>> {
    make_content_addressed_paths(&[store_path])
}

/// Runs `nix store make-content-addressed --json` once over several closure
/// roots, rewriting their shared closure members once, and returns the
/// rewrites Nix reports for the requested roots.
fn make_content_addressed_paths(store_paths: &[&str]) -> Result<HashMap<String, String>> {
    let described = match store_paths {
        [store_path] => (*store_path).to_string(),
        _ => format!("{} roots", store_paths.len()),
    };
    let mut command = nix_command("nix")?;
    command
        .args([
            "--extra-experimental-features",
            "nix-command ca-derivations",
            "store",
            "make-content-addressed",
            "--json",
        ])
        .args(store_paths);
    let output = run_nix_bounded(
        command,
        None,
        MAX_NIX_QUERY_STDOUT_BYTES,
        MAX_NIX_STDERR_BYTES,
        &format!("running nix store make-content-addressed on {described}"),
    )?;
    if !output.status.success() {
        bail!(
            "nix store make-content-addressed failed for {described}: {}",
            String::from_utf8_lossy(&output.stderr).trim(),
        );
    }
    let json: Value = serde_json::from_str(&String::from_utf8_lossy(&output.stdout))
        .with_context(|| format!("parsing make-content-addressed JSON for {described}"))?;
    let rewrites = json
        .get("rewrites")
        .and_then(Value::as_object)
        .ok_or_else(|| anyhow::anyhow!("make-content-addressed output missing 'rewrites'"))?;
    Ok(rewrites
        .iter()
        .filter_map(|(ia_path, ca_path)| {
            ca_path.as_str().map(|ca| {
                (
                    extract_hash(ia_path).to_string(),
                    extract_hash(ca).to_string(),
                )
            })
        })
        .collect())
}

/// Counts of realisation-graph mutations performed by [`write_store_files`].
#[derive(Debug, Default, Clone, Copy)]
pub(in crate::registry_ops) struct StoreWriteReport {
    /// Paths that gained their first record.
    pub(in crate::registry_ops) created: usize,
    /// Paths that gained an additional realisation.
    pub(in crate::registry_ops) blessed: usize,
    /// Paths whose realisation was already present, unchanged.
    pub(in crate::registry_ops) unchanged: usize,
    /// Whether content addresses were filled.
    pub(in crate::registry_ops) content_addressed: bool,
}

impl StoreWriteReport {
    pub(in crate::registry_ops) fn merge(&mut self, other: StoreWriteReport) {
        self.created += other.created;
        self.blessed += other.blessed;
        self.unchanged += other.unchanged;
        self.content_addressed |= other.content_addressed;
    }

    pub(in crate::registry_ops) fn summary(&self) -> String {
        format!(
            "{} created, {} blessed, {} unchanged{}",
            self.created,
            self.blessed,
            self.unchanged,
            if self.content_addressed {
                " (content-addressed)"
            } else {
                ""
            },
        )
    }
}

/// Write `store/` realisation records for every member of a store path's
/// runtime closure.
///
/// Records each member's exact NAR bytes and dependency edges; when
/// `content_addressed`, also its CA realisation and pinned dependency CAs
/// (from `nix store make-content-addressed`). A member already recorded with
/// *different* content for the same realisation fails the whole write unless
/// `bless` is set - an unexpected mismatch at publish time is exactly the
/// divergence the graph exists to surface, so it is never merged silently.
///
/// When `content_addressed` is requested but the local Nix cannot compute CA
/// paths, the member records are still written input-addressed and a warning
/// is printed (the graph stays valid for IA consumers).
pub(in crate::registry_ops) fn write_store_files(
    store: &StoreQueries,
    dir: &Path,
    store_path: &str,
    content_addressed: bool,
    bless: bool,
    printer: &Printer,
) -> Result<StoreWriteReport> {
    write_store_files_with_batch(
        store,
        dir,
        store_path,
        content_addressed,
        bless,
        None,
        printer,
    )
}

/// Writes `store/` realisation records either directly to disk or into a
/// shared in-memory [`StoreGraphBatch`] for race-free concurrent authoring.
pub(in crate::registry_ops) fn write_store_files_with_batch(
    store: &StoreQueries,
    dir: &Path,
    store_path: &str,
    content_addressed: bool,
    bless: bool,
    batch: Option<&StoreGraphBatch>,
    printer: &Printer,
) -> Result<StoreWriteReport> {
    let closure = store.closure_edges(store_path)?;
    let nars = store.closure_nars(store_path)?;
    let nar_by_hash: HashMap<&str, &ClosureMemberNar> =
        nars.iter().map(|m| (extract_hash(&m.path), m)).collect();

    let ca_by_hash: HashMap<String, String> = if content_addressed {
        match store.content_addresses(store_path) {
            Ok(map) => map,
            Err(err) => {
                printer.warning(&format!(
                    "content-addressing unavailable for {store_path}; writing \
                     input-addressed records only ({err:#})"
                ));
                HashMap::new()
            }
        }
    } else {
        HashMap::new()
    };
    let filled_ca = !ca_by_hash.is_empty();

    let mut report = StoreWriteReport {
        content_addressed: filled_ca,
        ..Default::default()
    };

    for (ia_hash, dep_hashes) in &closure {
        let Some(member) = nar_by_hash.get(ia_hash.as_str()) else {
            bail!("no NAR metadata for closure member {ia_hash} of {store_path}");
        };
        let nar = NarBytes::from_hash(&member.nar_hash, member.nar_size)
            .with_context(|| format!("building NAR entry for {}", member.path))?;
        let deps = dep_hashes
            .iter()
            .map(|dep| DepEdge {
                dep_ia: dep.clone(),
                dep_ca: ca_by_hash.get(dep).cloned(),
            })
            .collect();
        let realisation = Realisation {
            nar,
            ca: ca_by_hash.get(ia_hash).cloned(),
            deps,
        };

        let outcome = match batch {
            Some(batch) => batch.upsert_realisation(dir, ia_hash, realisation.clone(), bless)?,
            None => store::upsert_realisation(dir, ia_hash, realisation.clone(), bless)?,
        };
        match outcome {
            UpsertOutcome::Created => report.created += 1,
            UpsertOutcome::AlreadyPresent => report.unchanged += 1,
            UpsertOutcome::Blessed => report.blessed += 1,
            UpsertOutcome::Conflict(existing) => {
                let existing = existing
                    .iter()
                    .map(|r| match &r.ca {
                        Some(ca) => format!("ca:sha256:{ca} nar:sha256:{}", r.nar.sha256_nix32),
                        None => format!("nar:sha256:{}", r.nar.sha256_nix32),
                    })
                    .collect::<Vec<_>>()
                    .join("; ");
                bail!(
                    "{} is already recorded with different content\n  registry: {existing}\n  local:    nar:sha256:{}\n\
                     A publish-time mismatch is exactly what the store/ graph exists to catch:\n\
                     either the local rebuild legitimately diverged (re-run with --bless to\n\
                     add this realisation) or one of the two builds cannot be trusted.",
                    member.path,
                    realisation.nar.sha256_nix32,
                );
            }
        }
    }

    Ok(report)
}

/// Collect every unique `store_path` from the registry's package TOML
/// files (runtime closure roots only - sources and images are covered by
/// their own TOML hashes, not the graph).
pub(in crate::registry_ops) fn collect_package_store_paths(dir: &Path) -> Result<Vec<String>> {
    let packages_dir = dir.join("packages");
    let mut paths = std::collections::BTreeSet::new();
    if !packages_dir.is_dir() {
        return Ok(Vec::new());
    }

    for letter_entry in std::fs::read_dir(&packages_dir)
        .with_context(|| format!("reading {}", packages_dir.display()))?
    {
        let letter_path = letter_entry?.path();
        if !letter_path.is_dir() {
            continue;
        }
        for entry in std::fs::read_dir(&letter_path)
            .with_context(|| format!("reading {}", letter_path.display()))?
        {
            let path = entry?.path();
            if path.extension().and_then(|e| e.to_str()) != Some("toml") {
                continue;
            }
            const MAX_PACKAGE_TOML_BYTES: usize = 4 * 1024 * 1024;
            let content = crate::fs_io::read_bounded_utf8(&path, MAX_PACKAGE_TOML_BYTES)?;
            let value: toml::Value =
                toml::from_str(&content).with_context(|| format!("parsing {}", path.display()))?;
            let Some(versions) = value.get("versions").and_then(|v| v.as_array()) else {
                continue;
            };
            for version in versions {
                let Some(platforms) = version.get("platforms").and_then(|v| v.as_table()) else {
                    continue;
                };
                for platform in platforms.values() {
                    if let Some(sp) = platform.get("store_path").and_then(|v| v.as_str()) {
                        paths.insert(sp.to_string());
                    }
                }
            }
        }
    }

    Ok(paths.into_iter().collect())
}

mod queries;

pub(crate) use queries::StoreQueries;

#[cfg(test)]
mod tests;
