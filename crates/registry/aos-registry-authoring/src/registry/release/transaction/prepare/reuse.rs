//! Fail-closed reuse checks for unchanged `(package, version, platform)` groups
//! during isolated registry release preparation.
//!
//! When preparing a successor release on top of an existing registry tree,
//! unchanged package coordinates already carry committed package TOML,
//! signed DSSE provenance, transparency-log bindings, and blessed `store/`
//! realisation records. This module verifies every one of those invariants
//! against the incoming release intent before allowing `prepare-registry` to
//! skip re-authoring and re-signing a group. Any missing file, metadata drift,
//! signature mismatch, transparency-log mismatch, or unblessed store record
//! falls back cleanly to full re-authoring.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context as _, Result, bail};
use aos_registry_client::provenance::{
    TrustedProvenanceKey, builder_id as provenance_builder_id,
    verify_key_allowed_for_transparency_sequence, verify_statement_dsse_jsonl,
};
use aos_registry_client::registry::keys;
use aos_registry_client::registry::mirrors::read_registry_toml;
use aos_registry_client::registry::store::NarBytes;
use aos_registry_client::security::parse_signing_key;
use aos_registry_format::consumer::{AttestationMeta, NativeArtifactMeta, package_name_bucket};
use aos_registry_format::manifest::{PackageToml, PlatformEntry};
use aos_registry_format::release::RegistryReleaseEntry;
use aos_registry_format::store::{canonical_digest_hex, store_path_hash};
use serde::Deserialize;
use serde_json::Value;

use crate::registry::parse::parse_package_file;
use crate::registry::store::StoreMap;

use super::super::author::validate_publication;
use super::super::{RegistryPackagePublication, is_native_companion};

const MAX_PACKAGE_TOML_BYTES: usize = 4 * 1024 * 1024;
const MAX_PROVENANCE_FILE_BYTES: usize = 4 * 1024 * 1024;
const MAX_TRANSPARENCY_LOG_BYTES: usize = 64 * 1024 * 1024;
const TRANSPARENCY_LOG_PATH: &str = "transparency/package-provenance.jsonl";

#[derive(Debug, Deserialize)]
struct TransparencyLogLine {
    body: TransparencyLogBody,
}

#[derive(Debug, Deserialize)]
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

#[derive(Debug, Deserialize)]
struct TransparencyLogSource {
    store_path: String,
    nar_hash: String,
}

#[derive(Debug, Deserialize)]
struct TransparencyLogStatement {
    path: String,
    jsonl_sha256: String,
}

enum TransparencyLookup {
    Unique(Box<TransparencyLogBody>),
    Duplicate,
}

/// Shared read-only index of an isolated base registry used to verify whether
/// existing `(package, version, platform)` groups match the incoming intent.
pub(super) struct ReuseIndex<'a> {
    isolated: &'a Path,
    enabled: bool,
    store_map: StoreMap,
    registry_name: String,
    trusted_keys: Vec<TrustedProvenanceKey>,
    transparency: BTreeMap<String, TransparencyLookup>,
    packages: BTreeMap<String, Option<PackageToml>>,
}

impl<'a> ReuseIndex<'a> {
    /// Loads the isolated base registry's store graph, provenance trust roster,
    /// and transparency log once before checking individual package groups.
    ///
    /// Missing or unreadable base artifacts disable incremental reuse rather
    /// than failing early so first releases and partial fixtures fall through
    /// to ordinary authoring.
    pub(super) fn load(isolated: &'a Path) -> Self {
        Self::try_load(isolated).unwrap_or_else(|_| Self::disabled(isolated))
    }

    fn try_load(isolated: &'a Path) -> Result<Self> {
        let store_map = StoreMap::load(isolated).context("loading store map")?;
        if !store_map.is_present() {
            bail!("store/ graph is absent");
        }
        let (registry_name, trusted_keys) =
            load_trusted_provenance_keys(isolated).context("loading trusted provenance keys")?;
        let transparency = load_transparency_index(isolated).context("loading transparency log")?;

        Ok(Self {
            isolated,
            enabled: true,
            store_map,
            registry_name,
            trusted_keys,
            transparency,
            packages: BTreeMap::new(),
        })
    }

    fn disabled(isolated: &'a Path) -> Self {
        Self {
            isolated,
            enabled: false,
            store_map: StoreMap::default(),
            registry_name: String::new(),
            trusted_keys: Vec::new(),
            transparency: BTreeMap::new(),
            packages: BTreeMap::new(),
        }
    }

    /// Returns `true` only when every catalog field, named output, native
    /// companion commitment, store-graph blessing, signed provenance file, and
    /// transparency-log record for `(name, version, platform)` already matches
    /// `entries` and `publication` byte-for-byte in `isolated`.
    pub(super) fn group_is_reusable(
        &mut self,
        name: &str,
        version: &str,
        platform: &str,
        entries: &[RegistryReleaseEntry],
        publication: Option<&RegistryPackagePublication>,
    ) -> bool {
        self.check_group_reusable(name, version, platform, entries, publication)
            .is_ok()
    }

    fn check_group_reusable(
        &mut self,
        name: &str,
        version: &str,
        platform: &str,
        entries: &[RegistryReleaseEntry],
        publication: Option<&RegistryPackagePublication>,
    ) -> Result<()> {
        if !self.enabled {
            bail!("reuse index disabled");
        }
        let publication = publication.context("author provided no package publication")?;
        validate_publication(publication, name)?;

        let package = self
            .load_package(name)
            .cloned()
            .with_context(|| format!("existing package TOML absent or unreadable for {name}"))?;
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

        self.check_platform_entry(name, version, platform, platform_entry, entries)
    }

    fn load_package(&mut self, name: &str) -> Option<&PackageToml> {
        if !self.packages.contains_key(name) {
            let package_path = self
                .isolated
                .join("packages")
                .join(package_name_bucket(name))
                .join(format!("{name}.toml"));
            let parsed = aos_fs::read_regular_to_string(
                &package_path,
                aos_fs::RegularReadOptions::nofollow(MAX_PACKAGE_TOML_BYTES),
            )
            .ok()
            .and_then(|content| parse_package_file(&content).ok());
            self.packages.insert(name.to_owned(), parsed);
        }
        self.packages.get(name).and_then(Option::as_ref)
    }

    fn check_platform_entry(
        &self,
        name: &str,
        version: &str,
        platform: &str,
        platform_entry: &PlatformEntry,
        entries: &[RegistryReleaseEntry],
    ) -> Result<()> {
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

        if !self.native_companions_match(platform_entry, &expected_named_outputs) {
            bail!("native companion commitments differ");
        }

        // Every planned entry in the group must already be blessed in `store/`.
        for entry in entries {
            if !self.store_path_is_blessed(&entry.store_path) {
                bail!("store record missing or unblessed for {}", entry.store_path);
            }
        }

        // Primary output provenance must exist, verify against the trusted
        // roster, and match its transparency log and blessed store record.
        let primary_attestation = platform_entry.attestation();
        if !self.verify_provenance_binding(
            name,
            version,
            platform,
            &platform_entry.store_path,
            &platform_entry.source_drv,
            &platform_entry.source_nar_hash,
            &primary_attestation,
        ) {
            bail!("primary provenance verification failed");
        }

        // Every selectable named output with a `deploymentArtifact.<output>`
        // companion must also carry verified output-specific provenance.
        for (output, meta) in &platform_entry.named_outputs {
            if is_native_companion(output) {
                continue;
            }
            let companion_key = format!("deploymentArtifact.{output}");
            let expects_companion = expected_named_outputs.contains_key(companion_key.as_str());
            if expects_companion
                && !self.verify_provenance_binding(
                    name,
                    version,
                    platform,
                    &meta.store_path,
                    &platform_entry.source_drv,
                    &platform_entry.source_nar_hash,
                    &meta.attestation,
                )
            {
                bail!("named output {output} provenance verification failed");
            }
        }

        Ok(())
    }

    fn native_companions_match(
        &self,
        platform_entry: &PlatformEntry,
        expected_named_outputs: &BTreeMap<&str, &str>,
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
            if !self
                .companion_slot_matches(expected_named_outputs.get(output_name).copied(), actual)
            {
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
            if !self.companion_slot_matches(
                expected_named_outputs.get(companion_key.as_str()).copied(),
                meta.deployment.as_ref(),
            ) {
                return false;
            }
        }

        true
    }

    fn companion_slot_matches(
        &self,
        expected_path: Option<&str>,
        actual: Option<&NativeArtifactMeta>,
    ) -> bool {
        match (expected_path, actual) {
            (None, None) => true,
            (Some(expected), Some(artifact)) => {
                artifact.store_path == expected
                    && artifact.validate().is_ok()
                    && self.native_artifact_matches_store_graph(artifact)
            }
            _ => false,
        }
    }

    fn native_artifact_matches_store_graph(&self, artifact: &NativeArtifactMeta) -> bool {
        let Ok(hash) = store_path_hash(&artifact.store_path) else {
            return false;
        };
        let Some(record) = self.store_map.get(hash) else {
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

    fn store_path_is_blessed(&self, store_path: &str) -> bool {
        let Ok(hash) = store_path_hash(store_path) else {
            return false;
        };
        self.store_map
            .get(hash)
            .is_some_and(|record| !record.blessed_nars().is_empty())
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_provenance_binding(
        &self,
        name: &str,
        version: &str,
        platform: &str,
        store_path: &str,
        source_drv: &str,
        source_nar_hash: &str,
        attestation: &AttestationMeta,
    ) -> bool {
        let Some(provenance_ref) = attestation.provenance.as_deref() else {
            return false;
        };
        let Some(root_digest) = attestation.root_digest.as_deref() else {
            return false;
        };
        let Some(measurement) = attestation.measurement.as_deref() else {
            return false;
        };
        if !is_safe_provenance_path(provenance_ref) {
            return false;
        }

        let Some(TransparencyLookup::Unique(log_entry)) = self.transparency.get(provenance_ref)
        else {
            return false;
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
            return false;
        }

        let statement_path = self.isolated.join(provenance_ref);
        let Ok(jsonl) = aos_fs::read_regular_to_string(
            &statement_path,
            aos_fs::RegularReadOptions::nofollow(MAX_PROVENANCE_FILE_BYTES),
        ) else {
            return false;
        };
        if jsonl.trim().is_empty() {
            return false;
        }
        let actual_sha256 = format!("sha256:{}", aos_core::digest::sha256_hex(jsonl.as_bytes()));
        if actual_sha256 != log_entry.statement.jsonl_sha256 {
            return false;
        }

        let Ok((statement, key_id)) = verify_statement_dsse_jsonl(&jsonl, &self.trusted_keys)
        else {
            return false;
        };
        if verify_key_allowed_for_transparency_sequence(
            &self.trusted_keys,
            &key_id,
            log_entry.sequence,
        )
        .is_err()
        {
            return false;
        }
        if !statement_matches_binding(
            &statement,
            &self.registry_name,
            &key_id,
            name,
            version,
            platform,
            store_path,
            root_digest,
            measurement,
            provenance_ref,
        ) {
            return false;
        }

        self.store_blessing_matches_log(store_path, &log_entry.nar_hash, log_entry.nar_size)
    }

    fn store_blessing_matches_log(&self, store_path: &str, nar_hash: &str, nar_size: u64) -> bool {
        let Ok(hash) = store_path_hash(store_path) else {
            return false;
        };
        let Some(record) = self.store_map.get(hash) else {
            return false;
        };
        let Ok(expected) = NarBytes::from_hash(nar_hash, nar_size) else {
            return false;
        };
        let blessed = record.blessed_nars();
        !blessed.is_empty() && blessed.iter().all(|nar| *nar == expected)
    }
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

    let Some(params) = predicate
        .get("buildDefinition")
        .and_then(|def| def.get("externalParameters"))
    else {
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

fn load_trusted_provenance_keys(dir: &Path) -> Result<(String, Vec<TrustedProvenanceKey>)> {
    let registry_name = read_registry_toml(dir)?
        .map(|config| config.registry.name)
        .context("registry.toml lacks [registry].name")?;
    let roster = keys::load_keys_toml(dir)?.context("keys.toml is absent")?;
    if roster.active.is_empty() {
        bail!("keys.toml has no active keys");
    }

    let mut trusted = Vec::with_capacity(roster.active.len() + roster.revoked.len());
    for entry in &roster.active {
        if keys::is_revoked(&roster, &entry.id) {
            bail!("key '{}' is both active and revoked", entry.id);
        }
        let (entry_registry, _, _) = parse_signing_key(&entry.key)?;
        if entry_registry != registry_name {
            bail!("active key '{}' belongs to another registry", entry.id);
        }
        trusted.push(TrustedProvenanceKey {
            key_id: entry.id.clone(),
            key: entry.key.clone(),
            retired_before_sequence: None,
        });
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
        trusted.push(TrustedProvenanceKey {
            key_id: entry.id.clone(),
            key: key.clone(),
            retired_before_sequence: Some(retired_before_sequence),
        });
    }
    Ok((registry_name, trusted))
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
