//! CLI handlers and output formatting for `apm attest` package attestation commands.
//!
//! Coordinates measurement loading, generation verification, attestation
//! catalog queries, quote production, and enrollment.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use aos_cli_ui::output::{OutputMode, Printer};
use aos_registry_client::config;

use crate::cli::AttestEnrollmentMethod;
use crate::{
    attestation, install, native_deployment, package_attestation, profile, runtime_boundary,
};

/// Maximum size in bytes for a binary package attestation event log file.
const MAX_EVENT_LOG_BYTES: usize = 16 * 1024 * 1024;

/// Maximum size in bytes for a JSON package attestation measurement catalog.
const MAX_ATTESTATION_CATALOG_BYTES: usize = 16 * 1024 * 1024;

/// Maximum size in bytes for single-value attestation inputs (PCR 15 baseline or nonce).
const MAX_ATTESTATION_SCALAR_BYTES: usize = 64 * 1024;

#[derive(Debug)]
pub(crate) enum AttestationMeasurement {
    Pcr15(String),
    Quote {
        quote_dir: PathBuf,
        nonce: String,
        identity_files: Vec<PathBuf>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AttestationQuoteTrust {
    PcrValueOnly,
    BundleSelfConsistent,
    IdentityPinned { anchor: String, ak_ek_trusted: bool },
}

#[derive(Debug, serde::Serialize)]
pub(crate) struct GenerationVerificationSummary {
    activation_id: String,
    generation_id: String,
    sequence: u64,
    content: String,
    rederived: bool,
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct EmbeddedGenerationQuote {
    schema: String,
    nonce: String,
    pcr_selection: String,
    quoted_pcr15: String,
    ak_public: String,
    quote_message: String,
    quote_signature: String,
    quote_pcrs: String,
}

pub(crate) struct PreverifiedGenerationQuote {
    pub(crate) pcrs: attestation::QuotedPcrs,
    pub(crate) bundle: package_attestation::PackageQuoteBundleBinding,
}

impl attestation::QuoteChecker for PreverifiedGenerationQuote {
    fn check(&self, quote: &[u8], nonce: &[u8]) -> anyhow::Result<attestation::QuotedPcrs> {
        let embedded: EmbeddedGenerationQuote =
            serde_json::from_slice(quote).context("parsing embedded generation quote")?;
        if embedded.schema != "aos.gen-attestation-quote/v1"
            || embedded.pcr_selection != "sha256:7,11,12,15"
            || embedded.nonce != hex::encode(nonce)
            || embedded.quoted_pcr15 != self.pcrs.pcr15
            || embedded.ak_public != self.bundle.ak_public
            || embedded.quote_message != self.bundle.quote_message
            || embedded.quote_signature != self.bundle.quote_signature
            || embedded.quote_pcrs != self.bundle.quote_pcrs
        {
            bail!("embedded generation quote does not match the verified quote bundle");
        }
        Ok(self.pcrs.clone())
    }
}

pub(crate) fn read_attestation_measurement(
    pcr15: &Option<String>,
    quote_dir: &Option<PathBuf>,
    nonce: &Option<String>,
    nonce_file: &Option<PathBuf>,
    quote_identity_files: &[PathBuf],
) -> Result<AttestationMeasurement> {
    match (pcr15, quote_dir) {
        (Some(_), Some(_)) => bail!("use either --pcr15 or --quote-dir, not both"),
        (Some(pcr15), None) => {
            if nonce.is_some() || nonce_file.is_some() {
                bail!("--nonce and --nonce-file require --quote-dir");
            }
            if !quote_identity_files.is_empty() {
                bail!("--quote-identity-file requires --quote-dir");
            }
            Ok(AttestationMeasurement::Pcr15(pcr15.clone()))
        }
        (None, Some(quote_dir)) => Ok(AttestationMeasurement::Quote {
            quote_dir: quote_dir.clone(),
            nonce: read_attestation_nonce(nonce, nonce_file)?,
            identity_files: quote_identity_files.to_vec(),
        }),
        (None, None) => bail!("attest verify requires --pcr15 or --quote-dir"),
    }
}

pub(crate) struct VerifyPackageAttestationRequest<'a> {
    pub(crate) event_log: &'a Path,
    pub(crate) measurement: AttestationMeasurement,
    pub(crate) catalog_files: &'a [PathBuf],
    pub(crate) pcr15_baseline: &'a Option<String>,
    pub(crate) generation_attestation: Option<&'a Path>,
    pub(crate) generation_policy_file: Option<&'a Path>,
    pub(crate) result_file: Option<&'a Path>,
}

pub(crate) fn run_verify_package_attestation(
    config: &config::ApmConfig,
    request: VerifyPackageAttestationRequest<'_>,
    printer: &Printer,
) -> Result<()> {
    let VerifyPackageAttestationRequest {
        event_log,
        measurement,
        catalog_files,
        pcr15_baseline,
        generation_attestation,
        generation_policy_file,
        result_file,
    } = request;
    let (pcr15, trust, quoted_generation_quote) = match measurement {
        AttestationMeasurement::Pcr15(pcr15) => (pcr15, AttestationQuoteTrust::PcrValueOnly, None),
        AttestationMeasurement::Quote {
            quote_dir,
            nonce,
            identity_files,
        } => {
            let quote = package_attestation::verify_attestation_quote_bundle(
                &quote_dir,
                &nonce,
                &identity_files,
            )?;
            let trust = if quote.identity_pinned {
                AttestationQuoteTrust::IdentityPinned {
                    anchor: quote
                        .identity_label
                        .unwrap_or_else(|| "unlabeled".to_string()),
                    ak_ek_trusted: quote.ak_ek_trusted,
                }
            } else {
                AttestationQuoteTrust::BundleSelfConsistent
            };
            let pcrs = attestation::QuotedPcrs {
                pcr7: quote.quoted_pcr7,
                pcr11: quote.quoted_pcr11,
                pcr12: quote.quoted_pcr12,
                pcr15: quote.quoted_pcr15.clone(),
            };
            let checker = PreverifiedGenerationQuote {
                pcrs,
                bundle: quote.bundle,
            };
            (quote.quoted_pcr15, trust, Some(checker))
        }
    };
    let log = aos_fs::read_regular(
        event_log,
        aos_fs::RegularReadOptions::nofollow(MAX_EVENT_LOG_BYTES),
    )
    .with_context(|| format!("reading package event log {}", event_log.display()))?;
    let log = package_attestation::decode_package_event_log_bytes(&log)
        .with_context(|| format!("decoding package event log {}", event_log.display()))?;
    let catalog = load_package_attestation_catalog(config, catalog_files)?;
    let verified = package_attestation::verify_package_event_log_against_measurement_catalog(
        &log,
        &pcr15,
        pcr15_baseline.as_deref(),
        &catalog,
    )?;
    let generation = match generation_attestation {
        Some(path) => Some(verify_generation_attestation_cli(
            config,
            path,
            generation_policy_file.context(
                "--generation-attestation requires --generation-policy-file",
            )?,
            quoted_generation_quote.as_ref().context(
                "--generation-attestation requires --quote-dir; a bare PCR 15 value does not authenticate PCR 7/11/12 or the AK",
            )?,
            &trust,
            &verified,
        )?),
        None => {
            if generation_policy_file.is_some() {
                bail!(
                    "--generation-policy-file requires --generation-attestation"
                );
            }
            None
        }
    };

    if printer.mode() == OutputMode::Json {
        let mut output = serde_json::json!({
            "pcr15": verified.pcr15,
            "package_count": verified.package_count,
            "generation_attestations": &verified.generation_attestations,
        });
        if let Some(generation) = &generation {
            output["generation_verified"] = serde_json::json!(true);
            output["generation"] = serde_json::to_value(generation)?;
        }
        if matches!(
            trust,
            AttestationQuoteTrust::BundleSelfConsistent
                | AttestationQuoteTrust::IdentityPinned { .. }
        ) {
            output["quote_bundle_verified"] = serde_json::json!(true);
            output["ak_ek_trusted"] = serde_json::json!(matches!(
                &trust,
                AttestationQuoteTrust::IdentityPinned {
                    ak_ek_trusted: true,
                    ..
                }
            ));
            output["quote_identity_pinned"] = serde_json::json!(matches!(
                &trust,
                AttestationQuoteTrust::IdentityPinned { .. }
            ));
            if let AttestationQuoteTrust::IdentityPinned { anchor, .. } = &trust {
                output["quote_identity_label"] = serde_json::json!(anchor);
            }
        }
        if let Some(path) = result_file {
            write_attestation_result(path, &output)?;
        }
        printer.json(&output);
    } else {
        let mut message = format!(
            "AOS attestation event log verified ({} package events, {} generation attestations, PCR 15 {}).",
            verified.package_count,
            verified.generation_attestations.len(),
            verified.pcr15
        );
        if let Some(generation) = &generation {
            message.push_str(&format!(
                " Generation activation {} ({}) passed the full trust policy.",
                generation.activation_id, generation.generation_id
            ));
        }
        if trust == AttestationQuoteTrust::BundleSelfConsistent {
            message.push_str(" Quote bundle is self-consistent; AK/EK trust was not checked.");
        } else if let AttestationQuoteTrust::IdentityPinned {
            anchor,
            ak_ek_trusted,
        } = trust
        {
            if ak_ek_trusted {
                message.push_str(&format!(
                    " Quote bundle matches enrolled identity '{anchor}'."
                ));
            } else {
                message.push_str(&format!(
                    " Quote bundle matches pinned identity '{anchor}'; AK/EK trust was not checked."
                ));
            }
        }
        printer.success(&message);
    }
    Ok(())
}

pub(crate) fn read_attestation_baseline(path: &Path) -> Result<String> {
    let baseline = aos_fs::read_regular_to_string(
        path,
        aos_fs::RegularReadOptions::nofollow(MAX_ATTESTATION_SCALAR_BYTES),
    )
    .with_context(|| format!("reading package attestation baseline {}", path.display()))?;
    let baseline = baseline.trim();
    if baseline.is_empty() {
        bail!(
            "package attestation baseline file is empty: {}",
            path.display()
        );
    }

    Ok(baseline.to_string())
}

pub(crate) fn clear_attestation_result(path: &Path) -> Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .context("package attestation result path must have a parent directory")?;

    match fs::remove_file(path) {
        Ok(()) => std::fs::File::open(parent)
            .and_then(|directory| directory.sync_all())
            .with_context(|| {
                format!(
                    "syncing package attestation result directory {} after invalidation",
                    parent.display()
                )
            }),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| {
            format!(
                "invalidating prior package attestation result {}",
                path.display()
            )
        }),
    }
}

pub(crate) fn write_attestation_result(path: &Path, value: &serde_json::Value) -> Result<()> {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .context("package attestation result path must have a parent directory")?;
    let mut bytes = serde_json::to_vec(value).context("encoding package attestation result")?;
    bytes.push(b'\n');

    aos_fs::write_atomic(path, &bytes, aos_fs::AtomicWriteOptions::new().mode(0o644)).with_context(
        || {
            format!(
                "atomically replacing package attestation result {}",
                path.display()
            )
        },
    )
}

pub(crate) fn verify_generation_attestation_cli(
    config: &config::ApmConfig,
    record_path: &Path,
    policy_path: &Path,
    checker: &PreverifiedGenerationQuote,
    quote_trust: &AttestationQuoteTrust,
    cel: &package_attestation::PackageEventLogVerification,
) -> Result<GenerationVerificationSummary> {
    if !matches!(quote_trust, AttestationQuoteTrust::IdentityPinned { .. }) {
        bail!("native generation verification requires an enrolled quote identity");
    }
    let record: attestation::native::GenerationRecord =
        serde_json::from_slice(&native_deployment::read_regular_document(record_path)?)?;
    let policy: attestation::native_cli::Policy =
        serde_json::from_slice(&native_deployment::read_regular_document(policy_path)?)?;
    anyhow::ensure!(
        policy.schema == "aos.package.generation-attestation-policy",
        "unsupported native generation verifier policy"
    );
    let activation_id = record.activation_id.to_string();
    let digest = attestation::native::record_hash(&record)?;
    anyhow::ensure!(
        cel.generation_attestations.get(&activation_id) == Some(&digest.to_string()),
        "native generation evidence differs from its authenticated CEL event"
    );
    let prior = cel
        .generation_attestation_prefix_digests
        .get(&activation_id)
        .context("native generation has no unambiguous CEL prefix")?
        .clone();
    let (active, revoked, releases) = attestation::native_cli::authenticate_releases(
        &config.cache_path(),
        config.scope.trusted_keys_dirs(),
        &record,
    )?;
    let policy = attestation::native::VerifierPolicy {
        image: policy.image,
        expected_pcr7: policy.expected_pcr7,
        expected_pcr12: policy.expected_pcr12,
        library_nar_hash: policy.library_nar_hash,
        pcr15_baseline: cel.pcr15_baseline.clone(),
        prior_pcr15_event_digests: prior,
        roster_fingerprints: active,
        revoked_roster_fingerprints: revoked,
        releases,
        image_roots: policy.image_roots,
        allow_local_root_runtime_modules: policy.allow_local_root_runtime_modules,
        source_authorities: policy.source_authorities,
    };
    attestation::native::verify(
        &record,
        checker,
        &policy,
        digest.as_bytes(),
        &attestation::native::rederive,
    )?;
    Ok(GenerationVerificationSummary {
        activation_id,
        generation_id: record.profile_generation.to_string(),
        sequence: record.sequence,
        content: record.content,
        rederived: true,
    })
}

pub(crate) fn run_package_attestation_catalog(
    config: &config::ApmConfig,
    catalog_files: &[PathBuf],
    printer: &Printer,
) -> Result<()> {
    let catalog = load_package_attestation_catalog(config, catalog_files)?;
    if printer.mode() == OutputMode::Json {
        printer.json(&serde_json::json!(catalog));
        return Ok(());
    }
    if catalog.is_empty() {
        printer.info("No package attestation measurements in catalog.");
        return Ok(());
    }
    for entry in catalog {
        printer.plain(&format!(
            "{} {} {} {}",
            entry.name, entry.version, entry.root_digest, entry.measurement
        ));
    }
    Ok(())
}

fn load_package_attestation_catalog(
    config: &config::ApmConfig,
    catalog_files: &[PathBuf],
) -> Result<Vec<package_attestation::PackageMeasurementCatalogEntry>> {
    let registries = install::load_registries(config)?;
    let catalog = registries
        .registries()
        .iter()
        .flat_map(|registry| registry.package_versions().cloned())
        .collect::<Vec<_>>();
    let embedded = embedded_package_attestation_catalog()?;
    package_attestation_catalog_from_sources(&catalog, &embedded, catalog_files)
}

pub(crate) fn package_attestation_catalog_from_sources(
    registry_packages: &[aos_registry_format::consumer::PackageMeta],
    embedded_packages: &[package_attestation::PackageMeasurementCatalogEntry],
    catalog_files: &[PathBuf],
) -> Result<Vec<package_attestation::PackageMeasurementCatalogEntry>> {
    let mut catalog =
        package_attestation::package_measurement_catalog_from_package_meta(registry_packages)?;
    catalog.extend_from_slice(embedded_packages);
    for path in catalog_files {
        append_package_attestation_catalog(path, &mut catalog)?;
    }
    package_attestation::canonical_package_measurement_catalog(&catalog)
}

fn embedded_package_attestation_catalog()
-> Result<Vec<package_attestation::PackageMeasurementCatalogEntry>> {
    let profile = profile::Profile::open_readonly(runtime_boundary::profile_scope(true));
    let Some(generation) = profile.current_generation()? else {
        return Ok(Vec::new());
    };
    if !generation.path.join("native-deployment.json").is_file() {
        return Ok(Vec::new());
    }
    let committed = profile::deployment::committed_generation(&profile.path, generation.number)?;
    let mut catalog = Vec::new();
    for installed in profile::meta::list_meta(&profile)? {
        let Some(package) = installed.apm else {
            continue;
        };
        anyhow::ensure!(
            committed
                .deployment
                .artifacts()
                .iter()
                .any(|artifact| artifact.path == installed.store_path),
            "installed measurement metadata differs from its committed native payloads"
        );
        if let (Some(root_digest), Some(measurement)) = (
            package.attestation.root_digest,
            package.attestation.measurement,
        ) {
            catalog.push(package_attestation::PackageMeasurementCatalogEntry {
                name: package.name,
                version: package.version,
                root_digest,
                measurement,
            });
        }
    }
    package_attestation::canonical_package_measurement_catalog(&catalog)
}

fn append_package_attestation_catalog(
    path: &Path,
    catalog: &mut Vec<package_attestation::PackageMeasurementCatalogEntry>,
) -> Result<()> {
    let entries = read_package_attestation_catalog(path)?;
    catalog.extend(entries);
    Ok(())
}

pub(crate) fn read_package_attestation_catalog(
    path: &Path,
) -> Result<Vec<package_attestation::PackageMeasurementCatalogEntry>> {
    let content = aos_fs::read_regular_to_string(
        path,
        aos_fs::RegularReadOptions::nofollow(MAX_ATTESTATION_CATALOG_BYTES),
    )
    .with_context(|| format!("reading package attestation catalog {}", path.display()))?;
    serde_json::from_str(&content)
        .with_context(|| format!("parsing package attestation catalog {}", path.display()))
}

pub(crate) fn read_attestation_nonce(
    nonce: &Option<String>,
    nonce_file: &Option<PathBuf>,
) -> Result<String> {
    match (nonce.as_deref(), nonce_file.as_ref()) {
        (Some(_), Some(_)) => bail!("use either --nonce or --nonce-file, not both"),
        (Some(nonce), None) => Ok(nonce.to_string()),
        (None, Some(path)) => aos_fs::read_regular_to_string(
            path,
            aos_fs::RegularReadOptions::nofollow(MAX_ATTESTATION_SCALAR_BYTES),
        )
        .with_context(|| format!("reading attestation nonce {}", path.display()))
        .map(|nonce| nonce.trim().to_string()),
        (None, None) => bail!("attest quote requires --nonce or --nonce-file"),
    }
}

pub(crate) fn run_produce_package_attestation_quote(
    nonce: &str,
    output_dir: &Path,
    printer: &Printer,
) -> Result<()> {
    let quote = package_attestation::produce_package_quote(nonce, output_dir)?;
    let json = serde_json::to_value(&quote).context("serializing package quote artifacts")?;

    if printer.mode() == OutputMode::Json {
        printer.json(&json);
    } else {
        printer.success(&format!(
            "Package attestation quote written to {} ({}).",
            output_dir.display(),
            quote.pcr_selection
        ));
    }
    Ok(())
}

pub(crate) fn run_enroll_package_attestation_quote(
    quote_dir: &Path,
    catalog_file: &Path,
    label: &str,
    method: AttestEnrollmentMethod,
    evidence_file: &Path,
    printer: &Printer,
) -> Result<()> {
    let enrollment = package_attestation::enroll_quote_identity(
        quote_dir,
        catalog_file,
        label,
        method.as_str(),
        evidence_file,
    )?;
    let json = serde_json::to_value(&enrollment).context("serializing package quote enrollment")?;

    if printer.mode() == OutputMode::Json {
        printer.json(&json);
    } else {
        printer.success(&format!(
            "Enrolled package attestation identity '{}' in {} ({}).",
            enrollment.label,
            catalog_file.display(),
            enrollment.method
        ));
    }
    Ok(())
}
