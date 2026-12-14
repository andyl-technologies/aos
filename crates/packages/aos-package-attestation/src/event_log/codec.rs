//! Golden catalog normalization, TCG binary CEL decoding, and durable log I/O.

use super::*;

/// Extracts golden package measurement entries from registry package metadata.
///
/// Packages without both an attestation measurement and a root digest/hash are
/// omitted from the returned catalog.
///
/// # Errors
///
/// Currently infallible; returns `Result` for symmetry with catalog normalizers.
pub fn package_measurement_catalog_from_package_meta(
    catalog: &[PackageMeta],
) -> Result<Vec<PackageMeasurementCatalogEntry>> {
    Ok(catalog
        .iter()
        .filter_map(|meta| {
            let measurement = meta.attestation.measurement.as_ref()?;
            let root_digest = meta
                .attestation
                .root_digest
                .as_ref()
                .or(meta.attestation.root_hash.as_ref())?;
            Some(PackageMeasurementCatalogEntry {
                name: meta.name.clone(),
                version: meta.version.clone(),
                root_digest: root_digest.clone(),
                measurement: measurement.clone(),
            })
        })
        .collect::<Vec<_>>())
}

/// Returns a sorted, deduplicated, and digest-normalized golden measurement catalog.
///
/// # Errors
///
/// Returns an error if any digest is malformed or two entries for the same
/// package/version disagree on the expected measurement.
pub fn canonical_package_measurement_catalog(
    catalog: &[PackageMeasurementCatalogEntry],
) -> Result<Vec<PackageMeasurementCatalogEntry>> {
    let measurements = package_measurement_catalog(catalog)?;
    Ok(measurements
        .into_iter()
        .map(
            |((name, version), (measurement, root_digest))| PackageMeasurementCatalogEntry {
                name,
                version,
                root_digest,
                measurement: format!("sha256:{measurement}"),
            },
        )
        .collect())
}

pub(crate) fn package_measurement_catalog(
    catalog: &[PackageMeasurementCatalogEntry],
) -> Result<BTreeMap<(String, String), (String, String)>> {
    let mut measurements = BTreeMap::new();
    for entry in catalog {
        let measurement = parse_sha256_hex("registry package measurement", &entry.measurement)?;
        let root_digest = format!(
            "sha256:{}",
            parse_sha256_hex("registry package root digest", &entry.root_digest)?
        );
        let key = (entry.name.clone(), entry.version.clone());
        let value = (measurement, root_digest);
        if let Some(existing) = measurements.insert(key.clone(), value.clone())
            && existing != value
        {
            bail!(
                "registry catalog has conflicting golden measurements for {} {}",
                key.0,
                key.1
            );
        }
    }
    Ok(measurements)
}

pub(crate) fn validate_event_record_shape(line: usize, record: &OwnedEventLogRecord) -> Result<()> {
    if record.format != EVENT_LOG_FORMAT {
        bail!(
            "package event log line {line} has unsupported format '{}'",
            record.format
        );
    }
    if let Some(sequence_number) = record.sequence_number.value
        && sequence_number != line
    {
        bail!(
            "package event log line {line} has sequence_number {sequence_number}, expected {line}"
        );
    }
    if record.pcr != PCR_INDEX {
        bail!(
            "package event log line {line} targets PCR {}, expected {PCR_INDEX}",
            record.pcr
        );
    }
    if record.bank != PCR_BANK {
        bail!(
            "package event log line {line} uses bank '{}', expected {PCR_BANK}",
            record.bank
        );
    }
    validate_pcr_event_fields(line, record)?;
    Ok(())
}

pub(crate) fn validate_pcr_event_fields(line: usize, record: &OwnedEventLogRecord) -> Result<()> {
    let has_pcr_event_fields =
        record.pcr_index.present || record.digests.present || record.event_size.present;
    if !has_pcr_event_fields {
        return Ok(());
    }
    let pcr_index = record
        .pcr_index
        .value
        .with_context(|| format!("package event log line {line} is missing pcr_index"))?;
    if pcr_index != PCR_INDEX {
        bail!("package event log line {line} has pcr_index {pcr_index}, expected {PCR_INDEX}");
    }
    let event_size = record
        .event_size
        .value
        .with_context(|| format!("package event log line {line} is missing event_size"))?;
    let actual_event_size = record.event.len();
    if event_size != actual_event_size {
        bail!(
            "package event log line {line} has event_size {event_size}, expected {actual_event_size}"
        );
    }
    let digests = record
        .digests
        .value
        .as_ref()
        .with_context(|| format!("package event log line {line} is missing digests"))?;
    if digests.len() != 1 {
        bail!(
            "package event log line {line} has {} digest entries, expected 1",
            digests.len()
        );
    }
    let digest = &digests[0];
    if digest.algorithm != PCR_BANK {
        bail!(
            "package event log line {line} uses digest algorithm '{}', expected {PCR_BANK}",
            digest.algorithm
        );
    }
    let canonical_digest = parse_prefixed_sha256_hex("event digest", &record.digest)?;
    let listed_digest = parse_prefixed_sha256_hex("event digest list entry", &digest.digest)?;
    if listed_digest != canonical_digest {
        bail!("package event log line {line} digest list does not match digest");
    }
    Ok(())
}

pub(crate) fn decode_tcg_pcr_event2_log(bytes: &[u8]) -> Result<String> {
    let mut reader = TcgEventReader::new(bytes);
    let mut lines = Vec::new();
    let mut sequence_number = 1usize;
    while !reader.is_empty() {
        let record_start = reader.position();
        let pcr_index = reader.read_u32("PCRIndex")?;
        let event_type = reader.read_u32("EventType")?;
        let digest_count = reader.read_u32("Digest count")?;
        if digest_count != 1 {
            bail!(
                "TCG package event record {sequence_number} has {digest_count} digest entries, expected 1"
            );
        }
        let algorithm = reader.read_u16("Digest algorithm")?;
        if algorithm != TCG_ALG_SHA256 {
            bail!(
                "TCG package event record {sequence_number} uses digest algorithm 0x{algorithm:04x}, expected SHA-256"
            );
        }
        let digest = reader.read_bytes("Digest", SHA256_DIGEST_SIZE)?;
        let event_size = reader.read_u32("EventSize")?;
        let event_size = usize::try_from(event_size)
            .context("TCG package event size does not fit this platform")?;
        let event = reader.read_bytes("Event", event_size)?;
        let word = std::str::from_utf8(event).with_context(|| {
            format!("TCG package event record {sequence_number} payload is not UTF-8")
        })?;
        let pcr_index = u8::try_from(pcr_index).with_context(|| {
            format!("TCG package event record {sequence_number} PCRIndex does not fit in u8")
        })?;
        let digest = format!("sha256:{}", hex::encode(digest));
        let line = event_log_line_from_tcg_event(
            sequence_number,
            pcr_index,
            event_type,
            &digest,
            word,
        )
        .with_context(|| {
            format!(
                "decoding TCG package event record {sequence_number} at byte offset {record_start}"
            )
        })?;
        lines.push(line);
        sequence_number += 1;
    }

    if lines.is_empty() {
        Ok(String::new())
    } else {
        Ok(lines.join("\n") + "\n")
    }
}

pub(crate) struct TcgEventReader<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> TcgEventReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    fn is_empty(&self) -> bool {
        self.position == self.bytes.len()
    }

    fn position(&self) -> usize {
        self.position
    }

    fn read_u16(&mut self, field: &str) -> Result<u16> {
        let bytes = self.read_bytes(field, 2)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn read_u32(&mut self, field: &str) -> Result<u32> {
        let bytes = self.read_bytes(field, 4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn read_bytes(&mut self, field: &str, len: usize) -> Result<&'a [u8]> {
        let end = self
            .position
            .checked_add(len)
            .with_context(|| format!("TCG package event {field} length overflows"))?;
        let bytes = self.bytes.get(self.position..end).with_context(|| {
            format!(
                "TCG package event ended while reading {field}: need {len} bytes at offset {}",
                self.position
            )
        })?;
        self.position = end;
        Ok(bytes)
    }
}

pub(crate) fn event_log_line_from_tcg_event(
    sequence_number: usize,
    pcr_index: u8,
    tcg_event_type: u32,
    digest: &str,
    word: &str,
) -> Result<String> {
    let event_type = event_type_from_word(word)?;
    let mut pcr_value = None;
    let mut package = None;
    let mut version = None;
    let mut root_digest = None;
    let mut manifest_digest = None;
    let mut package_count = None;

    match event_type {
        PCR_BASELINE_EVENT_TYPE => {
            if tcg_event_type != TCG_EV_NO_ACTION {
                bail!(
                    "AOS PCR baseline TCG event uses EventType 0x{tcg_event_type:08x}, expected EV_NO_ACTION"
                );
            }
            let fields = parse_length_prefixed_word("aos-pcr-baseline-v1", word)?;
            pcr_value = Some(required_event_word_field(&fields, "pcr-value")?);
        }
        PACKAGE_SET_EVENT_TYPE => {
            if tcg_event_type == TCG_EV_NO_ACTION {
                bail!("AOS package-set TCG event must not use EV_NO_ACTION");
            }
            let fields = parse_length_prefixed_word("aos-package-set-v1", word)?;
            let count = required_event_word_field(&fields, "package-count")?;
            package_count = Some(
                count
                    .parse::<usize>()
                    .context("AOS package-set TCG event has invalid package-count")?,
            );
        }
        PACKAGE_EVENT_TYPE => {
            if tcg_event_type == TCG_EV_NO_ACTION {
                bail!("AOS package TCG event must not use EV_NO_ACTION");
            }
            let fields = parse_length_prefixed_word("aos-package-v1", word)?;
            package = Some(required_event_word_field(&fields, "name")?);
            version = Some(required_event_word_field(&fields, "version")?);
            root_digest = Some(required_event_word_field(&fields, "root-digest")?);
            manifest_digest = Some(required_event_word_field(&fields, "manifest-digest")?);
        }
        _ => unreachable!("event_type_from_word returned unsupported event type"),
    }

    let digests = [EventDigestRecord {
        algorithm: PCR_BANK,
        digest,
    }];
    let record = EventLogRecord {
        format: EVENT_LOG_FORMAT,
        sequence_number,
        pcr: pcr_index,
        pcr_index,
        bank: PCR_BANK,
        digests: &digests,
        event_type,
        digest,
        event_size: word.len(),
        event: word,
        pcr_value: pcr_value.as_deref(),
        package: package.as_deref(),
        version: version.as_deref(),
        root_digest: root_digest.as_deref(),
        manifest_digest: manifest_digest.as_deref(),
        package_count,
        generation_id: None,
        activation_id: None,
    };
    serde_json::to_string(&record).context("serializing decoded TCG package event")
}

pub(crate) fn event_type_from_word(word: &str) -> Result<&'static str> {
    if word_has_schema(word, "aos-pcr-baseline-v1") {
        Ok(PCR_BASELINE_EVENT_TYPE)
    } else if word_has_schema(word, "aos-package-set-v1") {
        Ok(PACKAGE_SET_EVENT_TYPE)
    } else if word_has_schema(word, "aos-package-v1") {
        Ok(PACKAGE_EVENT_TYPE)
    } else {
        bail!("TCG package event payload does not use a supported AOS package schema");
    }
}

pub(crate) fn word_has_schema(word: &str, schema: &str) -> bool {
    word == schema || word.as_bytes().get(schema.len()) == Some(&b'|')
}

pub(crate) fn required_event_word_field(
    fields: &BTreeMap<String, String>,
    field: &str,
) -> Result<String> {
    fields
        .get(field)
        .cloned()
        .with_context(|| format!("AOS package TCG event is missing {field}"))
}

pub(crate) fn parse_pcr_baseline_record(
    line: usize,
    record: &OwnedEventLogRecord,
    expected_baseline_pcr15: &str,
) -> Result<[u8; 32]> {
    let fields = parse_length_prefixed_word("aos-pcr-baseline-v1", &record.event)
        .with_context(|| format!("parsing PCR baseline event word on line {line}"))?;
    let pcr_value = fields
        .get("pcr-value")
        .with_context(|| format!("PCR baseline event on line {line} is missing pcr-value"))?;
    let json_value = record
        .pcr_value
        .as_deref()
        .with_context(|| format!("PCR baseline event on line {line} is missing pcr_value"))?;
    if json_value != pcr_value {
        bail!("PCR baseline event on line {line} pcr_value does not match the measured word");
    }
    let pcr_value = parse_prefixed_sha256_hex("PCR baseline value", pcr_value)?;
    if pcr_value != expected_baseline_pcr15 {
        bail!("PCR baseline event on line {line} does not match the expected baseline PCR 15");
    }
    let bytes = hex::decode(&pcr_value)
        .with_context(|| format!("decoding PCR baseline value on line {line}"))?;
    let pcr: [u8; 32] = bytes.try_into().map_err(|bytes: Vec<u8>| {
        anyhow::anyhow!("PCR baseline decoded to {} bytes", bytes.len())
    })?;
    Ok(pcr)
}

pub(crate) fn parse_package_set_record(
    line: usize,
    record: &OwnedEventLogRecord,
) -> Result<PendingPackageSet> {
    let fields = parse_length_prefixed_word("aos-package-set-v1", &record.event)
        .with_context(|| format!("parsing package-set event word on line {line}"))?;
    let count = fields
        .get("package-count")
        .with_context(|| format!("package-set event on line {line} is missing package-count"))?
        .parse::<usize>()
        .with_context(|| format!("package-set event on line {line} has invalid package-count"))?;
    let json_count = record
        .package_count
        .with_context(|| format!("package-set event on line {line} is missing package_count"))?;
    if json_count != count {
        bail!("package-set event on line {line} package_count does not match the measured word");
    }
    let digest_field = fields
        .get("package-digests")
        .with_context(|| format!("package-set event on line {line} is missing package-digests"))?;
    let expected_digests = if digest_field.is_empty() {
        Vec::new()
    } else {
        digest_field
            .split(',')
            .map(|digest| parse_prefixed_sha256_hex("package-set package digest", digest))
            .collect::<Result<Vec<_>>>()?
    };
    if expected_digests.len() != count {
        bail!(
            "package-set event on line {line} package-digests length does not match package-count"
        );
    }
    Ok(PendingPackageSet {
        remaining: count,
        expected_digests,
        next_digest: 0,
    })
}

pub(crate) fn verify_package_record(
    line: usize,
    record: &OwnedEventLogRecord,
    recorded_digest: &str,
    catalog: &BTreeMap<(String, String), (String, String)>,
) -> Result<VerifiedPackageMeasurement> {
    let package = record
        .package
        .as_deref()
        .with_context(|| format!("package event on line {line} is missing package"))?;
    let version = record
        .version
        .as_deref()
        .with_context(|| format!("package event on line {line} is missing version"))?;
    let root_digest = record
        .root_digest
        .as_deref()
        .with_context(|| format!("package event on line {line} is missing root_digest"))?;
    let manifest_digest = record
        .manifest_digest
        .as_deref()
        .with_context(|| format!("package event on line {line} is missing manifest_digest"))?;
    let expected_digest =
        package_measurement_digest(package, version, root_digest, manifest_digest);
    let expected_digest = parse_prefixed_sha256_hex("package event digest", &expected_digest)?;
    if expected_digest != recorded_digest {
        bail!("package event on line {line} does not match its tuple fields");
    }

    let key = (package.to_string(), version.to_string());
    let (catalog_measurement, catalog_root_digest) = catalog.get(&key).with_context(|| {
        format!("registry catalog has no golden measurement for {package} {version}")
    })?;
    if catalog_measurement != recorded_digest {
        bail!("package event on line {line} does not match the registry golden measurement");
    }
    if catalog_root_digest != &canonical_digest(root_digest) {
        bail!("package event on line {line} root digest does not match the registry catalog");
    }
    Ok(VerifiedPackageMeasurement {
        name: package.to_string(),
        version: version.to_string(),
        root_digest: canonical_digest(root_digest),
        manifest_digest: canonical_digest(manifest_digest),
        measurement: recorded_digest.to_string(),
    })
}

pub(crate) fn extend_replayed_pcr(pcr: &mut [u8; 32], event_digest_hex: &str) -> Result<()> {
    let event_digest = hex::decode(event_digest_hex)
        .with_context(|| format!("decoding event digest {event_digest_hex}"))?;
    if event_digest.len() != 32 {
        bail!(
            "event digest {event_digest_hex} decoded to {} bytes, expected 32",
            event_digest.len()
        );
    }
    let mut hasher = Sha256::new();
    hasher.update(*pcr);
    hasher.update(&event_digest);
    pcr.copy_from_slice(&hasher.finalize());
    Ok(())
}

pub(crate) fn event_digest_hex(event: &str) -> String {
    digest_for_word(event)
}

const MAX_EVENT_LOG_BYTES: usize = 64 * 1024 * 1024;

pub(crate) fn event_log_has_records(root: &Path) -> Result<bool> {
    let path = rooted_absolute_path(root, Path::new("/").join(AOS_PACKAGE_CEL_REL).as_path())?;
    let Some(bytes) = aos_fs::read_regular_optional(
        &path,
        aos_fs::RegularReadOptions::nofollow(MAX_EVENT_LOG_BYTES),
    )
    .with_context(|| format!("reading {}", path.display()))?
    else {
        return Ok(false);
    };
    let log = String::from_utf8(bytes)
        .with_context(|| format!("decoding UTF-8 event log {}", path.display()))?;
    Ok(log.lines().any(|line| !line.trim().is_empty()))
}

pub(crate) fn append_event_log(root: &Path, events: &[MeasurementEvent]) -> Result<()> {
    let path = rooted_absolute_path(root, Path::new("/").join(AOS_PACKAGE_CEL_REL).as_path())?;
    let (existing_lines, needs_separator, created_file) = match aos_fs::read_regular_optional(
        &path,
        aos_fs::RegularReadOptions::nofollow(MAX_EVENT_LOG_BYTES),
    )
    .with_context(|| format!("reading {}", path.display()))?
    {
        Some(bytes) => {
            let log = String::from_utf8(bytes)
                .with_context(|| format!("decoding UTF-8 event log {}", path.display()))?;
            (
                log.lines().count(),
                !log.is_empty() && !log.ends_with('\n'),
                false,
            )
        }
        None => (0, false, true),
    };
    let parent = path
        .parent()
        .with_context(|| format!("event log path has no parent: {}", path.display()))?;
    fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .with_context(|| format!("opening {}", path.display()))?;
    if needs_separator {
        writeln!(file).with_context(|| format!("writing {}", path.display()))?;
    }
    for (index, event) in events.iter().enumerate() {
        let line = event_log_line(existing_lines + index + 1, event)?;
        writeln!(file, "{line}").with_context(|| format!("writing {}", path.display()))?;
    }
    file.sync_all()
        .with_context(|| format!("syncing {}", path.display()))?;
    if created_file {
        aos_fs::sync_parent(&path)
            .with_context(|| format!("syncing parent directory of {}", path.display()))?;
    }
    Ok(())
}

pub(crate) fn event_log_line(sequence_number: usize, event: &MeasurementEvent) -> Result<String> {
    let package = event.package.as_ref();
    let digests = [EventDigestRecord {
        algorithm: PCR_BANK,
        digest: &event.digest,
    }];
    let record = EventLogRecord {
        format: EVENT_LOG_FORMAT,
        sequence_number,
        pcr: PCR_INDEX,
        pcr_index: PCR_INDEX,
        bank: PCR_BANK,
        digests: &digests,
        event_type: event.event_type,
        digest: &event.digest,
        event_size: event.word.len(),
        event: &event.word,
        pcr_value: event.pcr_value.as_deref(),
        package: package.map(|package| package.name.as_str()),
        version: package.map(|package| package.version.as_str()),
        root_digest: package.map(|package| package.root_digest.as_str()),
        manifest_digest: package.map(|package| package.manifest_digest.as_str()),
        package_count: event.package_count,
        generation_id: event.generation_id.as_deref(),
        activation_id: event.activation_id.as_deref(),
    };
    serde_json::to_string(&record).context("serializing package measurement event")
}
