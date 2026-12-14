//! Collection and durable TPM-quoted publication of native generation records.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use aos_core::Sha256Digest;

use super::{
    GENERATION_SCHEMA, GenerationRecord, MeasuredImageEvidence, bare_record_bytes, record_hash,
};
use crate::attestation;

// The TPM reader returns an algorithm-qualified digest. Compare typed values
// so its representation cannot be confused with raw quote-file hexadecimal.
pub(super) fn validate_image_pcr11(current: &str, expected: Sha256Digest) -> Result<()> {
    let current = Sha256Digest::parse(current).context("decoding live image PCR 11")?;
    ensure!(
        current == expected,
        "running image PCR 11 differs from its authenticated measurement"
    );
    Ok(())
}

/// Publishes native evidence for a committed generation and optionally quotes it.
///
/// A durable transaction fixes the activation identity before PCR extension.
/// Recovery reuses that identity and rejects changed inputs. Image expectations
/// are supplied by the authenticated boot backend, never inferred from live PCRs.
///
/// # Errors
///
/// Returns an error for inconsistent admission or retained transactions, missing
/// mandatory hardware evidence, a physical image mismatch, or failed publication.
pub fn persist(
    profile: &Path,
    generation: u32,
    image: MeasuredImageEvidence,
    require_quote: bool,
    detect_tpm: bool,
) -> Result<GenerationRecord> {
    let directory = profile.join(format!("gen-{generation}"));
    let transaction_path = directory.join(".native-attestation.pending.json");
    let record_path = directory.join("gen-attestation.json");
    let mut record = collect(profile, generation, image)?;
    const MAX_GENERATION_RECORD_BYTES: usize = 4 * 1024 * 1024;
    let retained: Option<GenerationRecord> = aos_fs::read_regular_optional(
        &transaction_path,
        aos_fs::RegularReadOptions::nofollow(MAX_GENERATION_RECORD_BYTES),
    )
    .context("reading native quote transaction")?
    .map(|bytes| serde_json::from_slice(&bytes))
    .transpose()?;
    if let Some(previous) = &retained {
        record.activation_id = previous.activation_id;
    }

    let has_tpm = detect_tpm && crate::package_attestation::tpm_available()?;
    let has_physical_pins = record.image.expected_pcr11.is_some()
        && record
            .image
            .root_verity_roothash
            .as_deref()
            .is_some_and(attestation::is_verity_roothash);
    if attestation::generation_quote_status(require_quote, has_tpm, has_physical_pins)?.is_some() {
        ensure!(
            retained.is_none(),
            "cannot recover a pending quoted activation without its authenticated physical pins and TPM"
        );
        attestation::write_canonical_json_atomic(&record_path, &record)?;
        return Ok(record);
    }

    let expected_pcr11 = record
        .image
        .expected_pcr11
        .context("missing authenticated PCR 11 pin")?;
    validate_image_pcr11(
        &crate::package_attestation::current_pcr11()?,
        expected_pcr11,
    )?;
    record.quote_status = attestation::QUOTE_STATUS_QUOTED.into();
    if let Some(previous) = &retained {
        ensure!(
            previous == &record,
            "pending native attestation disagrees with committed inputs"
        );
    } else {
        attestation::write_canonical_json_atomic(&transaction_path, &record)?;
    }

    let quote_directory = directory.join("gen-attestation-quote");
    let stage = directory.join(".gen-attestation-quote.pending");
    attestation::remove_private_quote_dir_if_exists(&stage)?;
    let digest = record_hash(&record)?;
    let generation_id = format!("{}:{}", record.sequence, record.content);
    ensure!(
        crate::package_attestation::measure_generation_attestation(
            Path::new("/"),
            &generation_id,
            &record.activation_id.to_string(),
            &bare_record_bytes(&record)?,
        )?,
        "TPM disappeared before native generation measurement"
    );
    let nonce = digest.hex();
    let artifacts = crate::package_attestation::produce_package_quote(&nonce, &stage)?;
    let quote = attestation::EmbeddedQuote {
        schema: "aos.gen-attestation-quote/v1".into(),
        nonce,
        pcr_selection: artifacts.pcr_selection.to_string(),
        quoted_pcr15: artifacts.quoted_pcr15,
        ak_public: attestation::read_hex(&stage.join("ak.pub"))?,
        quote_message: attestation::read_hex(&stage.join("quote.msg"))?,
        quote_signature: attestation::read_hex(&stage.join("quote.sig"))?,
        quote_pcrs: attestation::read_hex(&stage.join("quote.pcrs"))?,
    };
    record.quote = hex::encode(serde_json::to_vec(&quote)?);
    attestation::remove_private_quote_dir_if_exists(&quote_directory)?;
    std::fs::rename(&stage, &quote_directory)?;
    std::fs::File::open(&directory)?.sync_all()?;
    attestation::write_canonical_json_atomic(&record_path, &record)?;
    attestation::remove_file_durable_if_exists(&transaction_path)?;
    Ok(record)
}

/// Collects checked generation state and re-verifies its original admission.
///
/// This read boundary rejects pending activation. Physical image expectations
/// must come from the caller's authenticated boot contract; missing values
/// remain explicitly unavailable until a quote-capable caller supplies them.
///
/// # Errors
///
/// Returns an error for inconsistent committed state or descriptors, missing
/// admission, changed NARs, or failed source identity checks.
pub fn collect(
    profile: &Path,
    generation: u32,
    image: MeasuredImageEvidence,
) -> Result<GenerationRecord> {
    let committed = crate::profile::deployment::committed_generation(profile, generation)?;
    let executable = crate::install::native::packaged_path("AOS_NIX_STORE")?;
    let (descriptor, bytes) = aos_deployment::document::read_descriptor_in(
        &profile.join(format!("gen-{generation}/evaluation.json")),
        &executable,
        &aos_activation::adapter::CancellationToken::default(),
    )?;
    let evaluation = aos_deployment::input::read_evaluation_input(&descriptor)?;
    ensure!(
        evaluation.scope == committed.deployment.scope()
            && evaluation.packages == committed.deployment.resolved(),
        "attested input descriptor differs from the committed deployment"
    );
    let (descriptor_root, _) = aos_deployment::nix::store_root_and_suffix(&descriptor)?;
    ensure!(
        committed
            .deployment
            .inputs()
            .iter()
            .any(|root| Path::new(root) == descriptor_root),
        "committed generation does not retain its evaluation descriptor"
    );
    let executable = PathBuf::from(
        std::env::var_os("AOS_NIX_STORE")
            .context("native attestation requires its packaged Nix store executable")?,
    );
    let mut admission = crate::native_registry::VerifiedRegistryRoots::new(
        executable,
        &profile.join("deployment/registry-admissions"),
    )?;
    let mut inputs = BTreeMap::new();
    for root in committed.deployment.inputs().iter().chain(
        committed
            .deployment
            .artifacts()
            .iter()
            .map(|artifact| &artifact.path),
    ) {
        if !inputs.contains_key(root) {
            inputs.insert(root.clone(), admission.input_identity(root)?);
        }
    }
    let (library_root, _) = aos_deployment::nix::store_root_and_suffix(&evaluation.library)?;
    ensure!(
        inputs
            .get(library_root.to_str().context("library root is not UTF-8")?)
            .is_some_and(|evidence| evidence.nar_hash == evaluation.library_nar_hash),
        "library identity differs from its original admission"
    );
    Ok(GenerationRecord {
        schema: GENERATION_SCHEMA.into(),
        activation_id: Sha256Digest::of_bytes(rand::random::<[u8; 32]>()),
        profile_generation: generation,
        sequence: committed.sequence,
        content: committed.content,
        evaluation_input: descriptor,
        evaluation_sha256: Sha256Digest::of_bytes(bytes),
        evaluation,
        deployment_inputs: committed.deployment.inputs().to_vec(),
        inputs,
        outputs: committed.outputs,
        image,
        quote_status: attestation::QUOTE_STATUS_UNQUOTED.into(),
        quote: String::new(),
    })
}
