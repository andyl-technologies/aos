//! Package canonical event log (CEL) encoding, replay, and verification.
//!
//! Activation appends one JSON record per line to the package event log. Each
//! record carries a length-prefixed event word and its SHA-256 digest, and
//! replaying the digests in order reproduces PCR 15:
//!
//! ```text
//! {"format":"aos-package-cel-v1","sequence_number":0,"event_type":"aos-pcr-baseline",...}
//! {"format":"aos-package-cel-v1","sequence_number":1,"event_type":"aos-package",...}
//! ```
//!
//! This module also decodes binary TCG PCR event logs into the same line
//! format and checks replayed package events against a signed measurement
//! catalog.

mod codec;

pub use codec::{
    canonical_package_measurement_catalog, package_measurement_catalog_from_package_meta,
};
pub(crate) use codec::{
    append_event_log, decode_tcg_pcr_event2_log, event_digest_hex, event_log_has_records,
    extend_replayed_pcr, package_measurement_catalog, parse_package_set_record,
    parse_pcr_baseline_record, validate_event_record_shape, verify_package_record,
};

use super::*;

#[cfg(test)]
pub(super) fn measurement_events(
    root: &Path,
    installed: &[InstalledPackageRecord],
) -> Result<Vec<MeasurementEvent>> {
    let mut packages = Vec::new();
    for entry in installed {
        let Some(apm) = entry.apm.as_ref() else {
            continue;
        };
        if !apm.explicit || apm.deployment.is_none() {
            continue;
        }
        packages.push(measured_package(root, entry, apm)?);
    }
    packages.sort_by(|left, right| {
        left.name
            .cmp(&right.name)
            .then(left.version.cmp(&right.version))
            .then(left.root_digest.cmp(&right.root_digest))
    });

    let mut events = Vec::with_capacity(packages.len() + 1);
    let package_events = packages
        .into_iter()
        .map(package_event)
        .collect::<Result<Vec<_>>>()?;
    events.push(package_set_event(&package_events));
    events.extend(package_events);
    Ok(events)
}

#[cfg(test)]
pub(super) fn measured_package(
    _root: &Path,
    _entry: &InstalledPackageRecord,
    apm: &PackageInventoryDetails,
) -> Result<MeasuredPackage> {
    let root_digest = package_root_digest(apm)?;
    let manifest_digest = package_manifest_digest(apm)?;
    let package = MeasuredPackage {
        name: apm.name.clone(),
        version: apm.version.clone(),
        root_digest,
        manifest_digest,
    };

    if let Some(expected) = &apm.attestation.measurement {
        let expected = canonical_digest(expected);
        let actual = package_measurement_digest(
            &package.name,
            &package.version,
            &package.root_digest,
            &package.manifest_digest,
        );
        if expected != actual {
            bail!(
                "attestation measurement for package '{}' does not match installed metadata",
                apm.name
            );
        }
    }

    Ok(package)
}

#[cfg(test)]
pub(super) fn package_root_digest(apm: &PackageInventoryDetails) -> Result<String> {
    let root = apm.attestation.root_digest.as_ref().with_context(|| {
        format!(
            "package '{}' has no authenticated payload root digest",
            apm.name
        )
    })?;
    Ok(aos_core::Sha256Digest::parse(root)?.to_string())
}

#[cfg(test)]
pub(super) fn package_manifest_digest(apm: &PackageInventoryDetails) -> Result<String> {
    let deployment = apm.deployment.as_ref().with_context(|| {
        format!(
            "package '{}' has no authenticated native deployment envelope",
            apm.name
        )
    })?;
    native_package_binding_digest(
        deployment,
        apm.module_documentation.as_ref(),
        apm.qualification.as_ref(),
    )
}

/// Replays and verifies the package event log against a quoted PCR 15 value
/// and registry golden measurements.
///
/// # Errors
///
/// Returns an error when the log is malformed, PCR replay does not match
/// `expected_pcr15`, or any package tuple is missing from or disagrees with
/// the registry catalog.
#[cfg(test)]
pub fn verify_package_event_log_against_catalog(
    event_log: &str,
    expected_pcr15: &str,
    catalog: &[PackageMeta],
) -> Result<PackageEventLogVerification> {
    let catalog = package_measurement_catalog_from_package_meta(catalog)?;
    verify_package_event_log_against_measurement_catalog(event_log, expected_pcr15, None, &catalog)
}

/// Replays and verifies the package event log against explicit catalog entries.
///
/// This is used by fleet verification paths that combine registry metadata
/// with image-seeded package metadata before checking a quoted PCR 15 value.
///
/// # Errors
///
/// Returns an error when the log is malformed, PCR replay does not match
/// `expected_pcr15`, or any package tuple is missing from or disagrees with
/// the supplied golden catalog.
pub fn verify_package_event_log_against_measurement_catalog(
    event_log: &str,
    expected_pcr15: &str,
    expected_baseline_pcr15: Option<&str>,
    catalog: &[PackageMeasurementCatalogEntry],
) -> Result<PackageEventLogVerification> {
    let expected_pcr15 = parse_sha256_hex("expected PCR 15", expected_pcr15)?;
    let expected_baseline_pcr15 = expected_baseline_pcr15
        .map(|pcr15| parse_sha256_hex("expected baseline PCR 15", pcr15))
        .transpose()?;
    let catalog = package_measurement_catalog(catalog)?;
    let mut pcr = [0u8; 32];
    let mut package_count = 0usize;
    let mut pending_package_set: Option<PendingPackageSet> = None;
    let mut pending_current_packages: Vec<VerifiedPackageMeasurement> = Vec::new();
    let mut current_packages: Vec<VerifiedPackageMeasurement> = Vec::new();
    let mut saw_baseline = false;
    let mut saw_package_set = false;
    let mut generation_attestations = BTreeMap::new();
    let mut generation_attestation_prefix_digests = BTreeMap::new();
    let mut extended_event_digests = Vec::new();

    for (index, line) in event_log.lines().enumerate() {
        if line.trim().is_empty() {
            bail!("package event log contains a blank line at {}", index + 1);
        }
        let record: OwnedEventLogRecord = serde_json::from_str(line)
            .with_context(|| format!("parsing package event log line {}", index + 1))?;
        validate_event_record_shape(index + 1, &record)?;
        let event_digest = event_digest_hex(&record.event);
        let recorded_digest = parse_prefixed_sha256_hex("event digest", &record.digest)?;
        if recorded_digest != event_digest {
            bail!(
                "package event log line {} has an invalid event digest",
                index + 1
            );
        }
        match record.event_type.as_str() {
            PCR_BASELINE_EVENT_TYPE => {
                if index != 0 {
                    bail!("PCR baseline event must be the first package event log record");
                }
                if pending_package_set
                    .as_ref()
                    .is_some_and(|pending| pending.remaining != 0)
                {
                    bail!(
                        "package event log line {} resets PCR before the previous set completed",
                        index + 1
                    );
                }
                let Some(expected_baseline_pcr15) = expected_baseline_pcr15.as_deref() else {
                    bail!("PCR baseline event requires an expected baseline PCR 15 value");
                };
                pcr = parse_pcr_baseline_record(index + 1, &record, expected_baseline_pcr15)?;
                saw_baseline = true;
            }
            PACKAGE_SET_EVENT_TYPE => {
                extend_replayed_pcr(&mut pcr, &recorded_digest)?;
                if pending_package_set
                    .as_ref()
                    .is_some_and(|pending| pending.remaining != 0)
                {
                    bail!(
                        "package event log line {} starts a package set before the previous set completed",
                        index + 1
                    );
                }
                saw_package_set = true;
                let pending = parse_package_set_record(index + 1, &record)?;
                pending_current_packages = Vec::with_capacity(pending.remaining);
                if pending.remaining == 0 {
                    current_packages.clear();
                }
                pending_package_set = Some(pending);
            }
            PACKAGE_EVENT_TYPE => {
                extend_replayed_pcr(&mut pcr, &recorded_digest)?;
                let Some(pending) = pending_package_set.as_mut() else {
                    bail!(
                        "package event log line {} appears before a package-set event",
                        index + 1
                    );
                };
                if pending.remaining == 0 {
                    bail!(
                        "package event log line {} exceeds the declared package_count",
                        index + 1
                    );
                }
                let expected_digest = pending
                    .expected_digests
                    .get(pending.next_digest)
                    .with_context(|| {
                        format!(
                            "package event log line {} exceeds the package-set digest list",
                            index + 1
                        )
                    })?;
                if expected_digest != &recorded_digest {
                    bail!(
                        "package event log line {} does not match the package-set digest list",
                        index + 1
                    );
                }
                pending.remaining -= 1;
                pending.next_digest += 1;
                let package =
                    verify_package_record(index + 1, &record, &recorded_digest, &catalog)?;
                pending_current_packages.push(package);
                package_count += 1;
                if pending.remaining == 0 {
                    current_packages = std::mem::take(&mut pending_current_packages);
                }
            }
            GENERATION_EVENT_TYPE => {
                let prefix = extended_event_digests.clone();
                extend_replayed_pcr(&mut pcr, &recorded_digest)?;
                let generation_id = record.generation_id.as_deref().with_context(|| {
                    format!(
                        "generation attestation event on line {} is missing generation_id",
                        index + 1
                    )
                })?;
                let activation_id = record.activation_id.as_deref().with_context(|| {
                    format!(
                        "generation attestation event on line {} is missing activation_id",
                        index + 1
                    )
                })?;
                let value: serde_json::Value =
                    serde_json::from_str(&record.event).with_context(|| {
                        format!("parsing generation attestation event on line {}", index + 1)
                    })?;
                let sequence = value.get("sequence").and_then(serde_json::Value::as_u64);
                let content = value.get("content").and_then(serde_json::Value::as_str);
                let expected_generation = match (sequence, content) {
                    (Some(sequence), Some(content)) if sequence > 0 => {
                        aos_core::Sha256Digest::parse(content)?;
                        Some(format!("{sequence}:{content}"))
                    }
                    _ => None,
                };
                if value.get("schema").and_then(serde_json::Value::as_str)
                    != Some(crate::GENERATION_SCHEMA)
                    || expected_generation.as_deref() != Some(generation_id)
                    || value
                        .get("activation_id")
                        .and_then(serde_json::Value::as_str)
                        != Some(activation_id)
                {
                    bail!(
                        "generation attestation event on line {} has inconsistent identity",
                        index + 1
                    );
                }
                // Native evidence measures the record before attaching quote
                // bytes. A nonempty quote would authenticate itself and must
                // never enter the generation's measured CEL record.
                if value
                    .get("quote")
                    .is_some_and(|quote| quote.as_str() != Some(""))
                {
                    bail!(
                        "generation attestation event on line {} includes its quote in the measured record",
                        index + 1
                    );
                }
                if generation_attestations
                    .insert(
                        activation_id.to_string(),
                        format!("sha256:{recorded_digest}"),
                    )
                    .is_some()
                {
                    bail!("activation {activation_id} is measured more than once");
                }
                if generation_attestation_prefix_digests
                    .insert(activation_id.to_string(), prefix)
                    .is_some()
                {
                    bail!("activation {activation_id} has ambiguous CEL history");
                }
            }
            _ => bail!(
                "package event log line {} has unsupported event_type '{}'",
                index + 1,
                record.event_type
            ),
        }
        if record.event_type != PCR_BASELINE_EVENT_TYPE {
            extended_event_digests.push(format!("sha256:{recorded_digest}"));
        }
    }

    if !saw_package_set && generation_attestations.is_empty() {
        bail!("package event log contains no package-set event or generation attestation");
    }
    if expected_baseline_pcr15.is_some() && !saw_baseline {
        bail!("expected baseline PCR 15 was supplied but the event log has no PCR baseline event");
    }
    if pending_package_set
        .as_ref()
        .is_some_and(|pending| pending.remaining != 0)
    {
        bail!("package event log ended before the declared package set completed");
    }

    let pcr15 = hex::encode(pcr);
    if pcr15 != expected_pcr15 {
        bail!("package event log replayed PCR 15 {pcr15}, expected {expected_pcr15}");
    }

    Ok(PackageEventLogVerification {
        pcr15,
        pcr15_baseline: expected_baseline_pcr15,
        package_count,
        current_packages,
        generation_attestations,
        generation_attestation_prefix_digests,
    })
}

/// Decodes a package event log from either AOS JSONL CEL or binary TCG events.
///
/// The binary form is the TCG `TCG_PCR_EVENT2` record layout used by measured
/// boot event logs. AOS stores its length-prefixed event word as the event
/// payload, accepts a single SHA-256 digest entry, and reconstructs the JSONL
/// profile used by the verifier.
///
/// # Errors
///
/// Returns an error when the bytes are neither UTF-8 JSONL CEL nor a
/// well-formed sequence of AOS package `TCG_PCR_EVENT2` records.
pub fn decode_package_event_log_bytes(bytes: &[u8]) -> Result<String> {
    match bytes
        .iter()
        .copied()
        .find(|byte| !byte.is_ascii_whitespace())
    {
        Some(b'{') | None => String::from_utf8(bytes.to_vec())
            .context("decoding package event log as UTF-8 JSONL CEL"),
        Some(_) => decode_tcg_pcr_event2_log(bytes),
    }
}

/// Replays only the PCR 15 digest for a package event log.
///
/// This is useful for tests and for quote integrations that need to compare a
/// live PCR value after separately validating package catalog membership.
///
/// # Errors
///
/// Returns an error when the event log is malformed or contains an invalid
/// event digest.
#[cfg(test)]
pub(super) fn replay_package_event_log_pcr15(event_log: &str) -> Result<String> {
    let mut pcr = [0u8; 32];
    for (index, line) in event_log.lines().enumerate() {
        if line.trim().is_empty() {
            bail!("package event log contains a blank line at {}", index + 1);
        }
        let record: OwnedEventLogRecord = serde_json::from_str(line)
            .with_context(|| format!("parsing package event log line {}", index + 1))?;
        validate_event_record_shape(index + 1, &record)?;
        let event_digest = event_digest_hex(&record.event);
        let recorded_digest = parse_prefixed_sha256_hex("event digest", &record.digest)?;
        if recorded_digest != event_digest {
            bail!(
                "package event log line {} has an invalid event digest",
                index + 1
            );
        }
        if record.event_type == PCR_BASELINE_EVENT_TYPE {
            let expected = record
                .pcr_value
                .as_deref()
                .context("test PCR baseline record missing pcr_value")?;
            let expected = parse_prefixed_sha256_hex("test PCR baseline value", expected)?;
            pcr = parse_pcr_baseline_record(index + 1, &record, &expected)?;
        } else {
            extend_replayed_pcr(&mut pcr, &recorded_digest)?;
        }
    }
    Ok(hex::encode(pcr))
}

#[cfg(test)]
pub(super) fn package_event(package: MeasuredPackage) -> Result<MeasurementEvent> {
    let word = package_tuple_word(&package);
    let digest = format!("sha256:{}", digest_for_word(&word));
    Ok(MeasurementEvent {
        event_type: PACKAGE_EVENT_TYPE,
        word,
        digest,
        extends_pcr: true,
        pcr_value: None,
        package: Some(package),
        package_count: None,
        generation_id: None,
        activation_id: None,
    })
}

#[cfg(test)]
pub(super) fn package_set_event(package_events: &[MeasurementEvent]) -> MeasurementEvent {
    let digests = package_events
        .iter()
        .map(|event| event.digest.as_str())
        .collect::<Vec<_>>()
        .join(",");
    let word = length_prefixed_word(
        "aos-package-set-v1",
        &[
            ("package-count", package_events.len().to_string()),
            ("package-digests", digests),
        ],
    );
    let digest = format!("sha256:{}", digest_for_word(&word));
    MeasurementEvent {
        event_type: PACKAGE_SET_EVENT_TYPE,
        word,
        digest,
        extends_pcr: true,
        pcr_value: None,
        package: None,
        package_count: Some(package_events.len()),
        generation_id: None,
        activation_id: None,
    }
}

pub(super) fn pcr_baseline_event(pcr15: &str) -> MeasurementEvent {
    let pcr15 = canonical_digest(pcr15);
    let word = length_prefixed_word("aos-pcr-baseline-v1", &[("pcr-value", pcr15.clone())]);
    let digest = format!("sha256:{}", digest_for_word(&word));
    MeasurementEvent {
        event_type: PCR_BASELINE_EVENT_TYPE,
        word,
        digest,
        extends_pcr: false,
        pcr_value: Some(pcr15),
        package: None,
        package_count: None,
        generation_id: None,
        activation_id: None,
    }
}

#[cfg(test)]
pub(super) fn package_tuple_word(package: &MeasuredPackage) -> String {
    length_prefixed_word(
        "aos-package-v1",
        &[
            ("name", package.name.clone()),
            ("version", package.version.clone()),
            ("root-digest", package.root_digest.clone()),
            ("manifest-digest", package.manifest_digest.clone()),
        ],
    )
}

pub(super) fn length_prefixed_word(schema: &str, fields: &[(&str, String)]) -> String {
    let mut word = String::from(schema);
    for (name, value) in fields {
        word.push('|');
        word.push_str(name);
        word.push('=');
        word.push_str(&value.len().to_string());
        word.push(':');
        word.push_str(value);
    }
    word
}

pub(super) fn parse_length_prefixed_word(
    schema: &str,
    word: &str,
) -> Result<BTreeMap<String, String>> {
    if !word.starts_with(schema) {
        bail!("event word must start with schema '{schema}'");
    }
    let bytes = word.as_bytes();
    let mut fields = BTreeMap::new();
    let mut pos = schema.len();
    while pos < bytes.len() {
        if bytes[pos] != b'|' {
            bail!("event word field must start with '|'");
        }
        pos += 1;
        let name_start = pos;
        let Some(eq_rel) = bytes[pos..].iter().position(|byte| *byte == b'=') else {
            bail!("event word field is missing '='");
        };
        let eq = pos + eq_rel;
        let name = word
            .get(name_start..eq)
            .context("event word field name is not valid UTF-8")?;
        if name.is_empty() {
            bail!("event word field name must not be empty");
        }
        pos = eq + 1;
        let len_start = pos;
        let Some(colon_rel) = bytes[pos..].iter().position(|byte| *byte == b':') else {
            bail!("event word field is missing ':'");
        };
        let colon = pos + colon_rel;
        let len_text = word
            .get(len_start..colon)
            .context("event word field length is not valid UTF-8")?;
        let len = len_text
            .parse::<usize>()
            .context("event word field length is not a number")?;
        pos = colon + 1;
        let end = pos
            .checked_add(len)
            .context("event word field length overflows")?;
        let value = word
            .get(pos..end)
            .context("event word field value extends past the event word or splits UTF-8")?;
        if fields.insert(name.to_string(), value.to_string()).is_some() {
            bail!("event word contains duplicate field '{name}'");
        }
        pos = end;
    }
    Ok(fields)
}

