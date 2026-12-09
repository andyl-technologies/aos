//! Tab-separated line encoding, escaping, parsing, and digest primitives for reproduction artifacts.

use super::*;

pub(super) fn decode_artifact(
    text: &str,
) -> Result<ReproductionArtifact, ReproductionArtifactError> {
    let mut schema_version = None;
    let mut seed = None;
    let mut build_identity = None;
    let mut scenario = None;
    let mut components = Vec::new();
    let mut component_payloads = Vec::new();
    let mut schedule_digest = None;
    let mut schedule_len = None;
    let mut decisions = Vec::new();
    let mut fingerprint_tail = Vec::new();
    let mut sampling_config = None;

    for (line_index, line_text) in text.lines().enumerate() {
        let fields = parse_fields(line_text)?;
        let Some(tag) = fields.first().map(String::as_str) else {
            continue;
        };
        match tag {
            "schema" => {
                require_field_count(line_index, tag, &fields, 2)?;
                set_once(&mut schema_version, line_index, tag, fields[1].clone())?;
            }
            "seed" => {
                require_field_count(line_index, tag, &fields, 2)?;
                let parsed = parse_u64(line_index, tag, &fields[1])?;
                set_once(&mut seed, line_index, tag, parsed)?;
            }
            "identity" => {
                require_field_count(line_index, tag, &fields, 11)?;
                set_once(
                    &mut build_identity,
                    line_index,
                    tag,
                    PinnedBuildIdentity {
                        engine_version: fields[1].clone(),
                        engine_abi: fields[2].clone(),
                        artifact_abi: fields[3].clone(),
                        qemu_build_id: fields[4].clone(),
                        qemu_atomic_patch_hash: fields[5].clone(),
                        shmem_abi_version: fields[6].clone(),
                        guest_host_protocol_version: fields[7].clone(),
                        rpc_abi_version: fields[8].clone(),
                        rpc_abi_build: fields[9].clone(),
                        plugin_abi: fields[10].clone(),
                    },
                )?;
            }
            "scenario" => {
                let parsed = parse_component(line_index, tag, &fields)?;
                set_once(&mut scenario, line_index, tag, parsed)?;
            }
            "component" => {
                components.push(parse_component(line_index, tag, &fields)?);
            }
            "payload" => {
                require_field_count(line_index, tag, &fields, 3)?;
                component_payloads.push(ComponentPayload {
                    digest: fields[1].clone(),
                    bytes: parse_hex_bytes(line_index, tag, &fields[2])?,
                });
            }
            "schedule" => {
                require_field_count(line_index, tag, &fields, 3)?;
                let parsed_len = parse_usize(line_index, tag, &fields[2])?;
                set_once(&mut schedule_digest, line_index, tag, fields[1].clone())?;
                set_once(&mut schedule_len, line_index, tag, parsed_len)?;
            }
            "decision" => {
                require_field_count(line_index, tag, &fields, 6)?;
                decisions.push(RecordedDecision {
                    sequence: parse_u64(line_index, tag, &fields[1])?,
                    virtual_time_ticks: parse_u64(line_index, tag, &fields[2])?,
                    node: fields[3].clone(),
                    kind: fields[4].clone(),
                    payload_digest: fields[5].clone(),
                });
            }
            "fingerprint" => {
                require_field_count(line_index, tag, &fields, 5)?;
                fingerprint_tail.push(FingerprintTailSample {
                    index: parse_u64(line_index, tag, &fields[1])?,
                    instruction: parse_u64(line_index, tag, &fields[2])?,
                    node: fields[3].clone(),
                    digest: fields[4].clone(),
                });
            }
            "sampling" => {
                if fields.len() < 4 {
                    return Err(decode_line_error(
                        line_index,
                        tag,
                        "expected at least 4 fields",
                    ));
                }
                let region_count = parse_usize(line_index, tag, &fields[3])?;
                if fields.len() != region_count + 4 {
                    return Err(decode_line_error(
                        line_index,
                        tag,
                        "region count does not match fields",
                    ));
                }
                set_once(
                    &mut sampling_config,
                    line_index,
                    tag,
                    FingerprintSamplingConfig {
                        fine: fields[1].clone(),
                        coarse: fields[2].clone(),
                        regions: fields[4..].to_vec(),
                    },
                )?;
            }
            _ => {
                return Err(decode_line_error(line_index, tag, "unknown line tag"));
            }
        }
    }

    let schedule_len = schedule_len.ok_or_else(|| missing_line("schedule"))?;
    if schedule_len != decisions.len() {
        return Err(ReproductionArtifactError::Decode {
            reason: format!(
                "schedule declared {schedule_len} decisions but encoded {}",
                decisions.len()
            ),
        });
    }
    Ok(ReproductionArtifact {
        schema_version: schema_version.ok_or_else(|| missing_line("schema"))?,
        seed: seed.ok_or_else(|| missing_line("seed"))?,
        build_identity: build_identity.ok_or_else(|| missing_line("identity"))?,
        scenario: scenario.ok_or_else(|| missing_line("scenario"))?,
        schedule: ReproductionSchedule {
            digest: schedule_digest.ok_or_else(|| missing_line("schedule"))?,
            decisions,
        },
        components,
        component_payloads,
        fingerprint_tail,
        sampling_config: sampling_config.ok_or_else(|| missing_line("sampling"))?,
    })
}

pub(super) fn parse_component(
    line_index: usize,
    tag: &str,
    fields: &[String],
) -> Result<ContentAddressedComponent, ReproductionArtifactError> {
    require_field_count(line_index, tag, fields, 7)?;
    Ok(ContentAddressedComponent {
        kind: ComponentKind::parse(&fields[1])?,
        name: fields[2].clone(),
        digest: fields[3].clone(),
        store_uri: fields[4].clone(),
        media_type: fields[5].clone(),
        size_bytes: parse_u64(line_index, tag, &fields[6])?,
    })
}

pub(super) fn line(text: &mut String, fields: &[&str]) {
    for (index, field) in fields.iter().enumerate() {
        if index > 0 {
            text.push('\t');
        }
        text.push_str(&escape_field(field));
    }
    text.push('\n');
}

pub(super) fn component_line(text: &mut String, tag: &str, component: &ContentAddressedComponent) {
    line(
        text,
        &[
            tag,
            component.kind.as_str(),
            &component.name,
            &component.digest,
            &component.store_uri,
            &component.media_type,
            &component.size_bytes.to_string(),
        ],
    );
}

pub(super) fn record(material: &mut String, tag: &str, fields: &[&str]) {
    material.push_str(tag);
    for field in fields {
        material.push('\t');
        material.push_str(&escape_field(field));
    }
    material.push('\n');
}

pub(super) fn escape_field(value: &str) -> String {
    let mut escaped = String::new();
    for byte in value.bytes() {
        match byte {
            b'%' => escaped.push_str("%25"),
            b'\t' => escaped.push_str("%09"),
            b'\n' => escaped.push_str("%0A"),
            b'\r' => escaped.push_str("%0D"),
            _ => escaped.push(char::from(byte)),
        }
    }
    escaped
}

pub(super) fn parse_fields(line_text: &str) -> Result<Vec<String>, ReproductionArtifactError> {
    line_text.split('\t').map(unescape_field).collect()
}

pub(super) fn unescape_field(value: &str) -> Result<String, ReproductionArtifactError> {
    let bytes = value.as_bytes();
    let mut output = String::new();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] != b'%' {
            output.push(char::from(bytes[index]));
            index += 1;
            continue;
        }
        if index + 2 >= bytes.len() {
            return Err(ReproductionArtifactError::Decode {
                reason: format!("truncated escape in `{value}`"),
            });
        }
        let escape = &value[index + 1..index + 3];
        match escape {
            "25" => output.push('%'),
            "09" => output.push('\t'),
            "0A" => output.push('\n'),
            "0D" => output.push('\r'),
            _ => {
                return Err(ReproductionArtifactError::Decode {
                    reason: format!("unknown escape %{escape} in `{value}`"),
                });
            }
        }
        index += 3;
    }
    Ok(output)
}

pub(super) fn require_field_count(
    line_index: usize,
    tag: &str,
    fields: &[String],
    expected: usize,
) -> Result<(), ReproductionArtifactError> {
    if fields.len() == expected {
        return Ok(());
    }
    Err(decode_line_error(
        line_index,
        tag,
        &format!("expected {expected} fields, got {}", fields.len()),
    ))
}

pub(super) fn set_once<T>(
    slot: &mut Option<T>,
    line_index: usize,
    tag: &str,
    value: T,
) -> Result<(), ReproductionArtifactError> {
    if slot.is_some() {
        return Err(decode_line_error(
            line_index,
            tag,
            "duplicate singleton line",
        ));
    }
    *slot = Some(value);
    Ok(())
}

pub(super) fn parse_u64(
    line_index: usize,
    tag: &str,
    value: &str,
) -> Result<u64, ReproductionArtifactError> {
    value.parse::<u64>().map_err(|error| {
        decode_line_error(line_index, tag, &format!("invalid u64 `{value}`: {error}"))
    })
}

pub(super) fn parse_usize(
    line_index: usize,
    tag: &str,
    value: &str,
) -> Result<usize, ReproductionArtifactError> {
    value.parse::<usize>().map_err(|error| {
        decode_line_error(
            line_index,
            tag,
            &format!("invalid usize `{value}`: {error}"),
        )
    })
}

pub(super) fn parse_hex_bytes(
    line_index: usize,
    tag: &str,
    value: &str,
) -> Result<Vec<u8>, ReproductionArtifactError> {
    if !value.len().is_multiple_of(2) {
        return Err(decode_line_error(
            line_index,
            tag,
            "hex payload has odd length",
        ));
    }
    let mut bytes = Vec::with_capacity(value.len() / 2);
    for chunk in value.as_bytes().chunks(2) {
        let high = hex_nibble(chunk[0])
            .ok_or_else(|| decode_line_error(line_index, tag, "hex payload is malformed"))?;
        let low = hex_nibble(chunk[1])
            .ok_or_else(|| decode_line_error(line_index, tag, "hex payload is malformed"))?;
        bytes.push((high << 4) | low);
    }
    Ok(bytes)
}

pub(super) fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

pub(super) fn decode_line_error(
    line_index: usize,
    tag: &str,
    reason: &str,
) -> ReproductionArtifactError {
    ReproductionArtifactError::Decode {
        reason: format!("line {} `{tag}`: {reason}", line_index + 1),
    }
}

pub(super) fn missing_line(tag: &str) -> ReproductionArtifactError {
    ReproductionArtifactError::Decode {
        reason: format!("missing `{tag}` line"),
    }
}

pub(super) fn stable_digest(material: &[u8]) -> [u8; 32] {
    let mut output = [0u8; 32];
    for lane in 0..4 {
        let mut state = 0xcbf2_9ce4_8422_2325u64 ^ lane;
        for byte in b"crucible.reproduction.hash.v1"
            .iter()
            .copied()
            .chain([0xff])
            .chain(material.iter().copied())
        {
            state ^= u64::from(byte);
            state = state.wrapping_mul(0x0000_0100_0000_01b3);
            state ^= state.rotate_left(17);
        }
        output[lane as usize * 8..lane as usize * 8 + 8].copy_from_slice(&state.to_be_bytes());
    }
    output
}

pub(super) fn hex_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(char::from(HEX[(byte >> 4) as usize]));
        output.push(char::from(HEX[(byte & 0x0f) as usize]));
    }
    output
}
