//! Fail-closed reuse checks for unchanged `(package, version, platform)` groups
//! during isolated registry release preparation.
//!
//! When preparing a successor release on top of an existing registry tree — or
//! against a cryptographically verified predecessor release tree when the base
//! branch is an earlier commit or empty bootstrap base — unchanged package
//! coordinates already carry committed package TOML, signed DSSE provenance,
//! transparency-log bindings, and blessed `store/` realisation records. This
//! module verifies every one of those invariants against the incoming release
//! intent, the isolated registry's active trust roster, and any expected build
//! NAR identities before allowing `prepare-registry` to skip re-authoring and
//! re-signing a group. Any missing file, metadata drift, NAR mismatch, active
//! signing-key change, companion-digest drift, signature mismatch,
//! transparency-log mismatch, or unblessed store record falls back cleanly to
//! full re-authoring.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::{Context as _, Result, bail};
use aos_registry_client::provenance::{
    TrustedProvenanceKey, builder_id as provenance_builder_id,
    verify_key_allowed_for_transparency_sequence, verify_statement_dsse_jsonl,
};
use aos_registry_client::registry::keys;
use aos_registry_client::registry::mirrors::read_registry_toml;
use aos_registry_client::registry::store::{NarBytes, StoreEntry};
use aos_registry_client::security::parse_signing_key;
use aos_registry_format::consumer::{AttestationMeta, NativeArtifactMeta, package_name_bucket};
use aos_registry_format::manifest::{PackageToml, PlatformEntry};
use aos_registry_format::release::RegistryReleaseEntry;
use aos_registry_format::store::{canonical_digest_hex, store_path_hash};
use serde::Deserialize;
use serde_json::Value;

use crate::registry::parse::parse_package_file;
use crate::registry::store::StoreMap;
use crate::registry_ops::{
    PackageProvenanceTransparencyLogBody, PackageProvenanceTransparencySource,
    PackageProvenanceTransparencyStatement, PendingTransparencyRecord,
};

use super::super::author::validate_publication;
use super::super::{RegistryEntryAuthor, RegistryPackagePublication, is_native_companion};
use super::reuse_materialize::{
    ReusedPredecessorGroup, group_compatible_with_isolated, materialize_reused_groups,
    track_staged_store_records,
};

const MAX_PACKAGE_TOML_BYTES: usize = 4 * 1024 * 1024;
const MAX_PROVENANCE_FILE_BYTES: usize = 4 * 1024 * 1024;
const MAX_TRANSPARENCY_LOG_BYTES: usize = 64 * 1024 * 1024;
const TRANSPARENCY_LOG_PATH: &str = "transparency/package-provenance.jsonl";
const TRANSPARENCY_SCHEMA: &str = "https://andyl.com/aos/transparency/package-provenance/v1";

#[derive(Debug, Deserialize)]
struct TransparencyLogLine {
    body: TransparencyLogBody,
}

#[derive(Debug, Clone, Deserialize)]
struct TransparencyLogBody {
    sequence: u64,
    package: String,
    version: String,
    platform: String,
    store_path: String,
    nar_hash: String,
    nar_size: u64,
    #[serde(default)]
    root_digest: Option<String>,
    #[serde(default)]
    root_hash: Option<String>,
    #[serde(default)]
    root_hash_sig: Option<String>,
    provenance: String,
    measurement: String,
    #[serde(default)]
    source: Option<TransparencyLogSource>,
    statement: TransparencyLogStatement,
}

#[derive(Debug, Clone, Deserialize)]
struct TransparencyLogSource {
    store_path: String,
    nar_hash: String,
}

#[derive(Debug, Clone, Deserialize)]
struct TransparencyLogStatement {
    path: String,
    jsonl_sha256: String,
}

enum TransparencyLookup {
    Unique(Box<TransparencyLogBody>),
    Duplicate,
}

struct CachedPackage {
    parsed: PackageToml,
    raw_value: toml::Value,
}

struct ReuseTree<'a> {
    root: &'a Path,
    store_map: StoreMap,
    transparency: BTreeMap<String, TransparencyLookup>,
    packages: BTreeMap<String, Option<CachedPackage>>,
}

impl<'a> ReuseTree<'a> {
    fn try_load(root: &'a Path) -> Result<Self> {
        let store_map = StoreMap::load(root).context("loading store map")?;
        if !store_map.is_present() {
            bail!("store/ graph is absent");
        }
        let transparency = load_transparency_index(root).context("loading transparency log")?;
        Ok(Self {
            root,
            store_map,
            transparency,
            packages: BTreeMap::new(),
        })
    }

    fn load_package(&mut self, name: &str) -> Option<&CachedPackage> {
        if !self.packages.contains_key(name) {
            let package_path = self
                .root
                .join("packages")
                .join(package_name_bucket(name))
                .join(format!("{name}.toml"));
            let loaded = aos_fs::read_regular_to_string(
                &package_path,
                aos_fs::RegularReadOptions::nofollow(MAX_PACKAGE_TOML_BYTES),
            )
            .ok()
            .and_then(|content| {
                let parsed = parse_package_file(&content).ok()?;
                let raw_value: toml::Value = toml::from_str(&content).ok()?;
                Some(CachedPackage { parsed, raw_value })
            });
            self.packages.insert(name.to_owned(), loaded);
        }
        self.packages.get(name).and_then(Option::as_ref)
    }
}

/// Verified provenance artifact extracted while validating a reusable group.
struct VerifiedProvenanceOutput {
    companion_output: String,
    provenance_ref: String,
    jsonl_bytes: Vec<u8>,
    log_entry: TransparencyLogBody,
}

/// Shared read-only index of the isolated base registry and optional verified
/// predecessor registry used to reuse unchanged `(package, version, platform)`
/// groups fail-closed.
pub(super) struct ReuseIndex<'a> {
    isolated: &'a Path,
    registry_name: String,
    active_keys: Vec<TrustedProvenanceKey>,
    all_trusted_keys: Vec<TrustedProvenanceKey>,
    isolated_tree: Option<ReuseTree<'a>>,
    predecessor_tree: Option<ReuseTree<'a>>,
    staged_store: BTreeMap<String, StoreEntry>,
    reused_predecessor_groups: Vec<ReusedPredecessorGroup>,
}

/// Outcome of checking one `(package, version, platform)` group for reuse.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(super) enum ReuseDecision {
    /// Already present and verified in `isolated`; skip authoring.
    ReusedInPlace,
    /// Verified in `predecessor_registry` and queued for materialization into
    /// `isolated`; skip authoring and re-signing.
    ReusedFromPredecessor,
    /// Missing, changed, or failed any fail-closed check; must author freshly.
    FreshRequired,
}

impl<'a> ReuseIndex<'a> {
    /// Loads the isolated base registry's trust roster, store graph, and
    /// transparency log, plus an optional verified predecessor registry tree.
    ///
    /// Missing or unreadable trust rosters disable incremental reuse rather
    /// than failing early so first releases and partial fixtures fall through
    /// to ordinary authoring. An empty bootstrap base without `store/` or
    /// `transparency/` can still reuse verified groups from `predecessor`.
    pub(super) fn load(isolated: &'a Path, predecessor: Option<&'a Path>) -> Self {
        let Ok((registry_name, active_keys, all_trusted_keys)) =
            load_trusted_provenance_keys(isolated)
        else {
            return Self::disabled(isolated);
        };

        let isolated_tree = ReuseTree::try_load(isolated).ok();
        let predecessor_tree = predecessor.and_then(|dir| ReuseTree::try_load(dir).ok());

        Self {
            isolated,
            registry_name,
            active_keys,
            all_trusted_keys,
            isolated_tree,
            predecessor_tree,
            staged_store: BTreeMap::new(),
            reused_predecessor_groups: Vec::new(),
        }
    }

    fn disabled(isolated: &'a Path) -> Self {
        Self {
            isolated,
            registry_name: String::new(),
            active_keys: Vec::new(),
            all_trusted_keys: Vec::new(),
            isolated_tree: None,
            predecessor_tree: None,
            staged_store: BTreeMap::new(),
            reused_predecessor_groups: Vec::new(),
        }
    }

    /// Evaluates whether `(name, version, platform)` can be reused in place
    /// from `isolated`, or seeded fail-closed from `predecessor`.
    pub(super) fn evaluate_group(
        &mut self,
        name: &str,
        version: &str,
        platform: &str,
        entries: &[RegistryReleaseEntry],
        author: &dyn RegistryEntryAuthor,
    ) -> ReuseDecision {
        let Some(publication) = author.package_publication(name) else {
            return ReuseDecision::FreshRequired;
        };
        if validate_publication(publication, name).is_err() {
            return ReuseDecision::FreshRequired;
        }
        let expected_key_id = author.provenance_key_id();

        if self
            .check_isolated_group(
                name,
                version,
                platform,
                entries,
                publication,
                expected_key_id,
                author,
            )
            .is_ok()
        {
            return ReuseDecision::ReusedInPlace;
        }

        if let Ok(group) = self.verify_predecessor_group(
            name,
            version,
            platform,
            entries,
            publication,
            expected_key_id,
            author,
        ) {
            let isolated_store = self.isolated_tree.as_ref().map(|tree| &tree.store_map);
            if group_compatible_with_isolated(
                self.isolated,
                isolated_store,
                &self.staged_store,
                &group,
            ) {
                track_staged_store_records(&mut self.staged_store, isolated_store, &group);
                self.reused_predecessor_groups.push(group);
                return ReuseDecision::ReusedFromPredecessor;
            }
        }

        ReuseDecision::FreshRequired
    }

    /// Materializes every accepted predecessor group into `isolated`.
    pub(super) fn materialize_predecessor_groups(self) -> Result<usize> {
        let count = self.reused_predecessor_groups.len();
        materialize_reused_groups(self.isolated, self.reused_predecessor_groups)?;
        Ok(count)
    }

    #[allow(clippy::too_many_arguments)]
    fn check_isolated_group(
        &mut self,
        name: &str,
        version: &str,
        platform: &str,
        entries: &[RegistryReleaseEntry],
        publication: &RegistryPackagePublication,
        expected_key_id: Option<&str>,
        author: &dyn RegistryEntryAuthor,
    ) -> Result<()> {
        let Some(tree) = self.isolated_tree.as_mut() else {
            bail!("isolated reuse tree absent");
        };
        let keys = if expected_key_id.is_some() {
            &self.active_keys
        } else {
            &self.all_trusted_keys
        };
        let _ = verify_group_in_tree(
            tree,
            &self.registry_name,
            keys,
            expected_key_id,
            false,
            name,
            version,
            platform,
            entries,
            publication,
            author,
        )?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_predecessor_group(
        &mut self,
        name: &str,
        version: &str,
        platform: &str,
        entries: &[RegistryReleaseEntry],
        publication: &RegistryPackagePublication,
        expected_key_id: Option<&str>,
        author: &dyn RegistryEntryAuthor,
    ) -> Result<ReusedPredecessorGroup> {
        let Some(tree) = self.predecessor_tree.as_mut() else {
            bail!("predecessor reuse tree absent");
        };
        // Predecessor signatures must always verify under the isolated
        // registry's *active* key roster (never revoked keys).
        let (version_previous, platform_toml, verified_outputs, store_records) =
            verify_group_in_tree(
                tree,
                &self.registry_name,
                &self.active_keys,
                expected_key_id,
                true,
                name,
                version,
                platform,
                entries,
                publication,
                author,
            )?;

        // If `isolated` already has a transparency entry for any reused
        // provenance path, require identical metadata before accepting.
        if let Some(isolated_tree) = &self.isolated_tree {
            for output in &verified_outputs {
                match isolated_tree.transparency.get(&output.provenance_ref) {
                    None => {}
                    Some(TransparencyLookup::Duplicate) => {
                        bail!("isolated transparency log has duplicate provenance entry");
                    }
                    Some(TransparencyLookup::Unique(existing)) => {
                        if !transparency_bodies_equivalent(existing, &output.log_entry) {
                            bail!(
                                "isolated transparency log conflicts with predecessor entry for {}",
                                output.provenance_ref
                            );
                        }
                    }
                }
            }
        }

        let mut provenance_files = Vec::with_capacity(verified_outputs.len());
        let mut transparency_records = Vec::with_capacity(verified_outputs.len());
        for output in verified_outputs {
            provenance_files.push((output.provenance_ref, output.jsonl_bytes));
            transparency_records.push(PendingTransparencyRecord {
                companion_output: output.companion_output,
                body: PackageProvenanceTransparencyLogBody {
                    schema: TRANSPARENCY_SCHEMA.to_owned(),
                    sequence: 0,
                    previous_entry_hash: None,
                    package: output.log_entry.package,
                    version: output.log_entry.version,
                    platform: output.log_entry.platform,
                    store_path: output.log_entry.store_path,
                    nar_hash: output.log_entry.nar_hash,
                    nar_size: output.log_entry.nar_size,
                    root_digest: output.log_entry.root_digest,
                    root_hash: output.log_entry.root_hash,
                    root_hash_sig: output.log_entry.root_hash_sig,
                    provenance: output.log_entry.provenance,
                    measurement: output.log_entry.measurement,
                    source: output.log_entry.source.map(|source| {
                        PackageProvenanceTransparencySource {
                            store_path: source.store_path,
                            nar_hash: source.nar_hash,
                        }
                    }),
                    statement: PackageProvenanceTransparencyStatement {
                        path: output.log_entry.statement.path,
                        jsonl_sha256: output.log_entry.statement.jsonl_sha256,
                    },
                },
            });
        }

        Ok(ReusedPredecessorGroup {
            package: name.to_owned(),
            version: version.to_owned(),
            platform: platform.to_owned(),
            publication: publication.clone(),
            version_previous,
            platform_toml,
            provenance_files,
            transparency_records,
            store_records,
        })
    }
}

#[allow(clippy::too_many_arguments, clippy::type_complexity)]
fn verify_group_in_tree(
    tree: &mut ReuseTree<'_>,
    registry_name: &str,
    trusted_keys: &[TrustedProvenanceKey],
    expected_key_id: Option<&str>,
    collect_store_closure: bool,
    name: &str,
    version: &str,
    platform: &str,
    entries: &[RegistryReleaseEntry],
    publication: &RegistryPackagePublication,
    author: &dyn RegistryEntryAuthor,
) -> Result<(
    Option<String>,
    toml::Value,
    Vec<VerifiedProvenanceOutput>,
    Vec<(String, StoreEntry)>,
)> {
    let cached = tree
        .load_package(name)
        .with_context(|| format!("existing package TOML absent or unreadable for {name}"))?;
    let package = cached.parsed.clone();
    let raw_value = cached.raw_value.clone();

    if !header_matches(&package, name, publication) {
        bail!("package header metadata differs");
    }

    let matching_versions = package
        .versions
        .iter()
        .filter(|candidate| candidate.version == version)
        .collect::<Vec<_>>();
    let [version_entry] = matching_versions.as_slice() else {
        bail!("exact version entry absent or duplicated");
    };
    let platform_entry = version_entry
        .platforms
        .get(platform)
        .context("platform entry absent")?;

    let platform_toml = extract_raw_platform_table(&raw_value, version, platform)?;
    let version_previous = version_entry.previous.clone();

    let verified_outputs = check_platform_entry(
        tree,
        registry_name,
        trusted_keys,
        expected_key_id,
        name,
        version,
        platform,
        platform_entry,
        entries,
        author,
    )?;

    let store_records = if collect_store_closure {
        collect_reachable_store_records(&tree.store_map, platform_entry, entries)?
    } else {
        Vec::new()
    };

    Ok((
        version_previous,
        platform_toml,
        verified_outputs,
        store_records,
    ))
}

#[allow(clippy::too_many_arguments)]
fn check_platform_entry(
    tree: &ReuseTree<'_>,
    registry_name: &str,
    trusted_keys: &[TrustedProvenanceKey],
    expected_key_id: Option<&str>,
    name: &str,
    version: &str,
    platform: &str,
    platform_entry: &PlatformEntry,
    entries: &[RegistryReleaseEntry],
    author: &dyn RegistryEntryAuthor,
) -> Result<Vec<VerifiedProvenanceOutput>> {
    let out_entry = entries
        .iter()
        .find(|entry| entry.output == "out")
        .context("group has no out entry")?;
    if platform_entry.store_path != out_entry.store_path {
        bail!("primary store_path differs");
    }

    let expected_named_outputs: BTreeMap<&str, &str> = entries
        .iter()
        .filter(|entry| entry.output != "out")
        .map(|entry| (entry.output.as_str(), entry.store_path.as_str()))
        .collect();
    let actual_named_outputs: BTreeMap<&str, &str> = platform_entry
        .named_outputs
        .iter()
        .map(|(output, meta)| (output.as_str(), meta.store_path.as_str()))
        .collect();
    if actual_named_outputs != expected_named_outputs {
        bail!("named_outputs differ");
    }

    if !native_companions_match(
        &tree.store_map,
        platform_entry,
        &expected_named_outputs,
        author,
    ) {
        bail!("native companion commitments differ");
    }

    // Every planned entry in the group must already be blessed in `store/` and
    // match any expected build-report NAR identity.
    for entry in entries {
        if !store_path_matches_blessing(&tree.store_map, &entry.store_path, author) {
            bail!(
                "store record missing, unblessed, or NAR-mismatched for {}",
                entry.store_path
            );
        }
    }

    let mut verified_outputs = Vec::new();

    // Primary output provenance must exist, verify against the trusted roster,
    // bind any companion artifact digests, and match its transparency log and
    // blessed store record.
    let primary_attestation = platform_entry.attestation();
    let primary_verified = verify_provenance_binding(
        tree,
        registry_name,
        trusted_keys,
        expected_key_id,
        name,
        version,
        platform,
        "deploymentArtifact",
        &platform_entry.store_path,
        &platform_entry.source_drv,
        &platform_entry.source_nar_hash,
        &primary_attestation,
        platform_entry.deployment.as_ref(),
        platform_entry.module_documentation.as_ref(),
        platform_entry.qualification.as_ref(),
        author,
    )
    .context("primary provenance verification failed")?;
    verified_outputs.push(primary_verified);

    // Every selectable named output with a `deploymentArtifact.<output>`
    // companion must also carry verified output-specific provenance.
    for (output, meta) in &platform_entry.named_outputs {
        if is_native_companion(output) {
            continue;
        }
        let companion_key = format!("deploymentArtifact.{output}");
        let expects_companion = expected_named_outputs.contains_key(companion_key.as_str());
        if expects_companion {
            let output_verified = verify_provenance_binding(
                tree,
                registry_name,
                trusted_keys,
                expected_key_id,
                name,
                version,
                platform,
                &companion_key,
                &meta.store_path,
                &platform_entry.source_drv,
                &platform_entry.source_nar_hash,
                &meta.attestation,
                meta.deployment.as_ref(),
                platform_entry.module_documentation.as_ref(),
                platform_entry.qualification.as_ref(),
                author,
            )
            .with_context(|| format!("named output {output} provenance verification failed"))?;
            verified_outputs.push(output_verified);
        }
    }

    Ok(verified_outputs)
}

fn collect_reachable_store_records(
    store_map: &StoreMap,
    platform_entry: &PlatformEntry,
    entries: &[RegistryReleaseEntry],
) -> Result<Vec<(String, StoreEntry)>> {
    let mut stack = Vec::new();
    for entry in entries {
        stack.push(store_path_hash(&entry.store_path)?.to_owned());
    }
    for artifact in [
        platform_entry.deployment.as_ref(),
        platform_entry.module_documentation.as_ref(),
        platform_entry.qualification.as_ref(),
    ]
    .into_iter()
    .flatten()
    .chain(
        platform_entry
            .named_outputs
            .values()
            .filter_map(|meta| meta.deployment.as_ref()),
    ) {
        stack.push(store_path_hash(&artifact.store_path)?.to_owned());
        stack.extend(artifact.references.iter().cloned());
    }

    let mut visited = BTreeSet::new();
    let mut collected = Vec::new();
    while let Some(ia_hash) = stack.pop() {
        if !visited.insert(ia_hash.clone()) {
            continue;
        }
        let record = store_map
            .get(&ia_hash)
            .with_context(|| format!("predecessor store/ record missing for '{ia_hash}'"))?;
        if record.blessed_nars().is_empty() {
            bail!("predecessor store/ record unblessed for '{ia_hash}'");
        }
        for dep_ia in record.dep_ias() {
            if !visited.contains(&dep_ia) {
                stack.push(dep_ia);
            }
        }
        collected.push((ia_hash, record.clone()));
    }
    collected.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(collected)
}

fn extract_raw_platform_table(
    raw_package: &toml::Value,
    version: &str,
    platform: &str,
) -> Result<toml::Value> {
    let versions = raw_package
        .get("versions")
        .and_then(toml::Value::as_array)
        .context("package TOML lacks [[versions]]")?;
    let matching = versions
        .iter()
        .filter(|candidate| candidate.get("version").and_then(toml::Value::as_str) == Some(version))
        .collect::<Vec<_>>();
    let [version_table] = matching.as_slice() else {
        bail!("raw package TOML lacks exact version {version}");
    };
    version_table
        .get("platforms")
        .and_then(|platforms| platforms.get(platform))
        .cloned()
        .with_context(|| format!("raw package TOML lacks platform {platform}"))
}

fn native_companions_match(
    store_map: &StoreMap,
    platform_entry: &PlatformEntry,
    expected_named_outputs: &BTreeMap<&str, &str>,
    author: &dyn RegistryEntryAuthor,
) -> bool {
    let top_level = [
        ("deploymentArtifact", platform_entry.deployment.as_ref()),
        (
            "documentationArtifact",
            platform_entry.module_documentation.as_ref(),
        ),
        (
            "qualificationArtifact",
            platform_entry.qualification.as_ref(),
        ),
    ];
    for (output_name, actual) in top_level {
        if !companion_slot_matches(
            store_map,
            expected_named_outputs.get(output_name).copied(),
            actual,
            author,
        ) {
            return false;
        }
    }

    for (output, meta) in &platform_entry.named_outputs {
        if is_native_companion(output) {
            if meta.deployment.is_some() {
                return false;
            }
            continue;
        }
        let companion_key = format!("deploymentArtifact.{output}");
        if !companion_slot_matches(
            store_map,
            expected_named_outputs.get(companion_key.as_str()).copied(),
            meta.deployment.as_ref(),
            author,
        ) {
            return false;
        }
    }

    true
}

fn companion_slot_matches(
    store_map: &StoreMap,
    expected_path: Option<&str>,
    actual: Option<&NativeArtifactMeta>,
    author: &dyn RegistryEntryAuthor,
) -> bool {
    match (expected_path, actual) {
        (None, None) => true,
        (Some(expected), Some(artifact)) => {
            if artifact.store_path != expected || artifact.validate().is_err() {
                return false;
            }
            if let Some((expected_hash, expected_size)) = author.expected_nar_identity(expected) {
                let Ok(expected_nar) = NarBytes::from_hash(expected_hash, expected_size) else {
                    return false;
                };
                let Ok(actual_nar) = NarBytes::from_hash(&artifact.nar_hash, artifact.nar_size)
                else {
                    return false;
                };
                if actual_nar != expected_nar {
                    return false;
                }
            }
            native_artifact_matches_store_graph(store_map, artifact)
        }
        _ => false,
    }
}

fn native_artifact_matches_store_graph(
    store_map: &StoreMap,
    artifact: &NativeArtifactMeta,
) -> bool {
    let Ok(hash) = store_path_hash(&artifact.store_path) else {
        return false;
    };
    let Some(record) = store_map.get(hash) else {
        return false;
    };
    if record.blessed_nars().is_empty() {
        return false;
    }
    record.realisations.iter().any(|realization| {
        let mut references = realization
            .deps
            .iter()
            .map(|edge| edge.dep_ia.clone())
            .collect::<Vec<_>>();
        references.sort();
        references.dedup();
        realization
            .nar
            .matches(&artifact.nar_hash, artifact.nar_size)
            && references == artifact.references
    })
}

fn store_path_matches_blessing(
    store_map: &StoreMap,
    store_path: &str,
    author: &dyn RegistryEntryAuthor,
) -> bool {
    let Ok(hash) = store_path_hash(store_path) else {
        return false;
    };
    let Some(record) = store_map.get(hash) else {
        return false;
    };
    let blessed = record.blessed_nars();
    if blessed.is_empty() {
        return false;
    }
    if let Some((expected_hash, expected_size)) = author.expected_nar_identity(store_path) {
        let Ok(expected_nar) = NarBytes::from_hash(expected_hash, expected_size) else {
            return false;
        };
        return blessed.iter().all(|nar| *nar == expected_nar);
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn verify_provenance_binding(
    tree: &ReuseTree<'_>,
    registry_name: &str,
    trusted_keys: &[TrustedProvenanceKey],
    expected_key_id: Option<&str>,
    name: &str,
    version: &str,
    platform: &str,
    companion_output: &str,
    store_path: &str,
    source_drv: &str,
    source_nar_hash: &str,
    attestation: &AttestationMeta,
    deployment: Option<&NativeArtifactMeta>,
    documentation: Option<&NativeArtifactMeta>,
    qualification: Option<&NativeArtifactMeta>,
    author: &dyn RegistryEntryAuthor,
) -> Result<VerifiedProvenanceOutput> {
    let provenance_ref = attestation
        .provenance
        .as_deref()
        .context("missing provenance reference")?;
    let root_digest = attestation
        .root_digest
        .as_deref()
        .context("missing root_digest")?;
    let measurement = attestation
        .measurement
        .as_deref()
        .context("missing measurement")?;
    if !is_safe_provenance_path(provenance_ref) {
        bail!("unsafe provenance path '{provenance_ref}'");
    }

    let Some(TransparencyLookup::Unique(log_entry)) = tree.transparency.get(provenance_ref) else {
        bail!("unique transparency log entry absent for '{provenance_ref}'");
    };
    if !transparency_entry_matches_toml(
        log_entry,
        name,
        version,
        platform,
        store_path,
        source_drv,
        source_nar_hash,
        attestation,
    ) {
        bail!("transparency log entry differs from package TOML");
    }

    if let Some((expected_hash, expected_size)) = author.expected_nar_identity(store_path) {
        let expected_nar = NarBytes::from_hash(expected_hash, expected_size)?;
        let log_nar = NarBytes::from_hash(&log_entry.nar_hash, log_entry.nar_size)?;
        if log_nar != expected_nar {
            bail!("transparency log NAR identity differs from build report");
        }
    }

    let statement_path = tree.root.join(provenance_ref);
    let jsonl = aos_fs::read_regular_to_string(
        &statement_path,
        aos_fs::RegularReadOptions::nofollow(MAX_PROVENANCE_FILE_BYTES),
    )
    .with_context(|| format!("reading provenance {}", statement_path.display()))?;
    if jsonl.trim().is_empty() {
        bail!("provenance statement is empty");
    }
    let actual_sha256 = format!("sha256:{}", aos_core::digest::sha256_hex(jsonl.as_bytes()));
    if actual_sha256 != log_entry.statement.jsonl_sha256 {
        bail!("provenance statement SHA-256 differs from transparency log");
    }

    let (statement, key_id) = verify_statement_dsse_jsonl(&jsonl, trusted_keys)?;
    if let Some(expected_key_id) = expected_key_id
        && key_id != expected_key_id
    {
        bail!("provenance signed by key '{key_id}', expected active key '{expected_key_id}'");
    }
    verify_key_allowed_for_transparency_sequence(trusted_keys, &key_id, log_entry.sequence)?;

    if !statement_matches_binding(
        &statement,
        registry_name,
        &key_id,
        name,
        version,
        platform,
        store_path,
        root_digest,
        measurement,
        provenance_ref,
        log_entry.source.as_ref(),
        deployment,
        documentation,
        qualification,
    ) {
        bail!("provenance DSSE statement binding mismatch");
    }

    if !store_blessing_matches_log(
        &tree.store_map,
        store_path,
        &log_entry.nar_hash,
        log_entry.nar_size,
    ) {
        bail!("store blessing differs from transparency log");
    }

    Ok(VerifiedProvenanceOutput {
        companion_output: companion_output.to_owned(),
        provenance_ref: provenance_ref.to_owned(),
        jsonl_bytes: jsonl.into_bytes(),
        log_entry: (**log_entry).clone(),
    })
}

fn store_blessing_matches_log(
    store_map: &StoreMap,
    store_path: &str,
    nar_hash: &str,
    nar_size: u64,
) -> bool {
    let Ok(hash) = store_path_hash(store_path) else {
        return false;
    };
    let Some(record) = store_map.get(hash) else {
        return false;
    };
    let Ok(expected) = NarBytes::from_hash(nar_hash, nar_size) else {
        return false;
    };
    let blessed = record.blessed_nars();
    !blessed.is_empty() && blessed.iter().all(|nar| *nar == expected)
}

fn transparency_bodies_equivalent(left: &TransparencyLogBody, right: &TransparencyLogBody) -> bool {
    left.package == right.package
        && left.version == right.version
        && left.platform == right.platform
        && left.store_path == right.store_path
        && left.nar_hash == right.nar_hash
        && left.nar_size == right.nar_size
        && left.root_digest == right.root_digest
        && left.root_hash == right.root_hash
        && left.root_hash_sig == right.root_hash_sig
        && left.provenance == right.provenance
        && left.measurement == right.measurement
        && left
            .source
            .as_ref()
            .map(|source| (&source.store_path, &source.nar_hash))
            == right
                .source
                .as_ref()
                .map(|source| (&source.store_path, &source.nar_hash))
        && left.statement.path == right.statement.path
        && left.statement.jsonl_sha256 == right.statement.jsonl_sha256
}

fn header_matches(
    package: &PackageToml,
    name: &str,
    publication: &RegistryPackagePublication,
) -> bool {
    package.package.name == name
        && package.package.description == publication.description
        && package.package.homepage == publication.homepage
        && package.package.license == publication.license_expression
        && package.package.maintainer == publication.maintainers.join(", ")
}

fn is_safe_provenance_path(path: &str) -> bool {
    if !path.starts_with("provenance/") || !path.ends_with(".intoto.jsonl") {
        return false;
    }
    !path.contains('\\')
        && path
            .split('/')
            .all(|segment| !segment.is_empty() && segment != "." && segment != "..")
}

#[allow(clippy::too_many_arguments)]
fn transparency_entry_matches_toml(
    entry: &TransparencyLogBody,
    name: &str,
    version: &str,
    platform: &str,
    store_path: &str,
    source_drv: &str,
    source_nar_hash: &str,
    attestation: &AttestationMeta,
) -> bool {
    let entry_root_digest = entry.root_digest.as_deref().or(entry.root_hash.as_deref());
    if entry.statement.path != entry.provenance
        || entry.package != name
        || entry.version != version
        || entry.platform != platform
        || entry.store_path != store_path
        || entry_root_digest != attestation.root_digest.as_deref()
        || entry.root_hash != attestation.root_hash
        || entry.root_hash_sig != attestation.root_hash_sig
        || Some(entry.measurement.as_str()) != attestation.measurement.as_deref()
    {
        return false;
    }
    match &entry.source {
        Some(source) => source.store_path == source_drv && source.nar_hash == source_nar_hash,
        None => source_drv.is_empty() && source_nar_hash.is_empty(),
    }
}

#[allow(clippy::too_many_arguments)]
fn statement_matches_binding(
    statement: &Value,
    registry_name: &str,
    key_id: &str,
    name: &str,
    version: &str,
    platform: &str,
    store_path: &str,
    root_digest: &str,
    measurement: &str,
    provenance_ref: &str,
    source: Option<&TransparencyLogSource>,
    deployment: Option<&NativeArtifactMeta>,
    documentation: Option<&NativeArtifactMeta>,
    qualification: Option<&NativeArtifactMeta>,
) -> bool {
    let Ok(expected_root_hex) = canonical_digest_hex(root_digest) else {
        return false;
    };
    let Ok(expected_measurement_hex) = canonical_digest_hex(measurement) else {
        return false;
    };

    let Some(subjects) = statement.get("subject").and_then(Value::as_array) else {
        return false;
    };
    let Some(primary_subject) = subjects.first() else {
        return false;
    };
    if primary_subject.get("name").and_then(Value::as_str) != Some(store_path) {
        return false;
    }
    if !subject_digest_matches_hex(primary_subject, &expected_root_hex) {
        return false;
    }

    if let Some(deployment) = deployment {
        let Ok(expected_binding) = aos_registry_format::measurement::native_package_binding_digest(
            deployment,
            documentation,
            qualification,
        ) else {
            return false;
        };
        let Ok(expected_binding_hex) = canonical_digest_hex(&expected_binding) else {
            return false;
        };
        let expected_binding_name =
            format!("aos:package-runtime-binding:{name}:{version}:{platform}");
        let Some(binding_subject) = subjects.iter().find(|subject| {
            subject.get("name").and_then(Value::as_str) == Some(expected_binding_name.as_str())
        }) else {
            return false;
        };
        if !subject_digest_matches_hex(binding_subject, &expected_binding_hex) {
            return false;
        }
        let recomputed_measurement = aos_registry_format::measurement::package_measurement_digest(
            name,
            version,
            root_digest,
            &expected_binding,
        );
        if recomputed_measurement != measurement {
            return false;
        }
    }

    let expected_measurement_name = format!("aos:package-measurement:{name}:{version}:{platform}");
    let Some(measurement_subject) = subjects.iter().find(|subject| {
        subject.get("name").and_then(Value::as_str) == Some(expected_measurement_name.as_str())
    }) else {
        return false;
    };
    if !subject_digest_matches_hex(measurement_subject, &expected_measurement_hex) {
        return false;
    }

    let Some(predicate) = statement.get("predicate") else {
        return false;
    };
    let builder_id = predicate
        .get("runDetails")
        .and_then(|run| run.get("builder"))
        .and_then(|builder| builder.get("id"))
        .and_then(Value::as_str);
    if builder_id != Some(provenance_builder_id(registry_name, key_id).as_str()) {
        return false;
    }

    let Some(build_def) = predicate.get("buildDefinition") else {
        return false;
    };
    if let Some(source) = source {
        let Some(deps) = build_def
            .get("resolvedDependencies")
            .and_then(Value::as_array)
        else {
            return false;
        };
        let expected_uri = format!("nix:{}", source.store_path);
        let Ok(expected_source_hex) = canonical_digest_hex(&source.nar_hash) else {
            return false;
        };
        let Some(source_dep) = deps
            .iter()
            .find(|dep| dep.get("uri").and_then(Value::as_str) == Some(expected_uri.as_str()))
        else {
            return false;
        };
        if !subject_digest_matches_hex(source_dep, &expected_source_hex) {
            return false;
        }
    }

    let Some(params) = build_def.get("externalParameters") else {
        return false;
    };
    params.get("package").and_then(Value::as_str) == Some(name)
        && params.get("version").and_then(Value::as_str) == Some(version)
        && params.get("platform").and_then(Value::as_str) == Some(platform)
        && params.get("store_path").and_then(Value::as_str) == Some(store_path)
        && params.get("root_digest").and_then(Value::as_str) == Some(root_digest)
        && params.get("provenance").and_then(Value::as_str) == Some(provenance_ref)
}

fn subject_digest_matches_hex(subject: &Value, expected_hex: &str) -> bool {
    let Some(digest) = subject.get("digest").and_then(Value::as_object) else {
        return false;
    };
    if let Some(sha256) = digest.get("sha256").and_then(Value::as_str) {
        return sha256.eq_ignore_ascii_case(expected_hex);
    }
    if let Some(nar_hash) = digest.get("nix:narHash").and_then(Value::as_str) {
        return canonical_digest_hex(nar_hash)
            .is_ok_and(|actual| actual.eq_ignore_ascii_case(expected_hex));
    }
    false
}

fn load_trusted_provenance_keys(
    dir: &Path,
) -> Result<(String, Vec<TrustedProvenanceKey>, Vec<TrustedProvenanceKey>)> {
    let registry_name = read_registry_toml(dir)?
        .map(|config| config.registry.name)
        .context("registry.toml lacks [registry].name")?;
    let roster = keys::load_keys_toml(dir)?.context("keys.toml is absent")?;
    if roster.active.is_empty() {
        bail!("keys.toml has no active keys");
    }

    let mut active = Vec::with_capacity(roster.active.len());
    let mut all = Vec::with_capacity(roster.active.len() + roster.revoked.len());
    for entry in &roster.active {
        if keys::is_revoked(&roster, &entry.id) {
            bail!("key '{}' is both active and revoked", entry.id);
        }
        let (entry_registry, _, _) = parse_signing_key(&entry.key)?;
        if entry_registry != registry_name {
            bail!("active key '{}' belongs to another registry", entry.id);
        }
        let key = TrustedProvenanceKey {
            key_id: entry.id.clone(),
            key: entry.key.clone(),
            retired_before_sequence: None,
        };
        active.push(key.clone());
        all.push(key);
    }
    for entry in &roster.revoked {
        let Some(key) = entry.key.as_ref() else {
            continue;
        };
        let retired_before_sequence = entry
            .provenance_before_sequence
            .context("revoked key lacks provenance-before-sequence")?;
        let (entry_registry, _, _) = parse_signing_key(key)?;
        if entry_registry != registry_name {
            bail!("revoked key '{}' belongs to another registry", entry.id);
        }
        all.push(TrustedProvenanceKey {
            key_id: entry.id.clone(),
            key: key.clone(),
            retired_before_sequence: Some(retired_before_sequence),
        });
    }
    Ok((registry_name, active, all))
}

fn load_transparency_index(dir: &Path) -> Result<BTreeMap<String, TransparencyLookup>> {
    let path = dir.join(TRANSPARENCY_LOG_PATH);
    let content = aos_fs::read_regular_to_string(
        &path,
        aos_fs::RegularReadOptions::nofollow(MAX_TRANSPARENCY_LOG_BYTES),
    )
    .with_context(|| format!("reading {}", path.display()))?;

    let mut entries = BTreeMap::new();
    for line in content.lines().filter(|line| !line.trim().is_empty()) {
        let parsed: TransparencyLogLine =
            serde_json::from_str(line).context("parsing transparency log entry")?;
        let key = parsed.body.provenance.clone();
        match entries.get_mut(&key) {
            Some(existing) => *existing = TransparencyLookup::Duplicate,
            None => {
                entries.insert(key, TransparencyLookup::Unique(Box::new(parsed.body)));
            }
        }
    }
    Ok(entries)
}
