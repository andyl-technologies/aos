//! Signature and content verification for mirrored Nix archive payloads.
//!
//! Narinfo signatures authenticate the signed `NarHash`; NAR verification
//! decompresses the downloaded bytes and checks that hash. The mirror and
//! pull-through paths use these helpers before accepting cache content.

use anyhow::{Context, Result};
use sha2::{Digest, Sha256};

// Decoder dictionaries need an independent bound because they are not part of
// the archive's signed uncompressed size.
const MAX_NAR_DECOMPRESSION_MEMORY_BYTES: u64 = 256 * 1024 * 1024;

/// Verifies that a narinfo carries a valid Ed25519 signature by a trusted key.
///
/// A narinfo signature covers the Nix fingerprint formed from its store path,
/// NAR hash, NAR size, and references. Trusted keys use the registry roster
/// form `name:Ed25519:<base64-wire-key>`; the key name must also match the
/// signature name.
///
/// # Errors
///
/// Returns an error when the trusted-key set is empty, the narinfo cannot be
/// parsed, it has no signature, or no signature verifies with a trusted key.
pub fn verify_narinfo_signature(narinfo: &str, trusted_keys: &[String]) -> Result<()> {
    if trusted_keys.is_empty() {
        anyhow::bail!("cannot verify narinfo signature: trusted key set is empty");
    }

    let info = aos_nar::info::parse(narinfo).context("parsing narinfo for signature check")?;
    if info.signatures.is_empty() {
        anyhow::bail!("narinfo for {} carries no Sig", info.store_path);
    }

    let store_dir = info
        .store_path
        .rsplit_once('/')
        .map(|(directory, _)| directory.to_string())
        .unwrap_or_default();
    let references: Vec<String> = info
        .references
        .iter()
        .map(|reference| {
            let basename = reference.rsplit('/').next().unwrap_or(reference);
            if store_dir.is_empty() {
                basename.to_string()
            } else {
                format!("{store_dir}/{basename}")
            }
        })
        .collect();
    let fingerprint = aos_nar::cache::NarInfoSigner::fingerprint(
        &info.store_path,
        &info.nar_hash,
        info.nar_size as i64,
        &references,
    );

    for signature_line in &info.signatures {
        let Some((signature_name, signature_base64)) = signature_line.split_once(':') else {
            continue;
        };
        let Ok(signature) = aos_crypto::ed25519::parse_signature_base64(signature_base64) else {
            continue;
        };

        for trusted_key in trusted_keys {
            let Ok((key_name, raw_key)) =
                aos_registry_format::sshsig::trusted_key_ed25519(trusted_key)
            else {
                continue;
            };
            if key_name != signature_name {
                continue;
            }

            let Ok(verifying_key) = aos_crypto::ed25519::parse_verifying_key_bytes(&raw_key) else {
                continue;
            };
            if aos_crypto::ed25519::verify_strict(
                &verifying_key,
                fingerprint.as_bytes(),
                &signature,
            )
            .is_ok()
            {
                return Ok(());
            }
        }
    }

    anyhow::bail!(
        "narinfo for {} has no valid Sig by a trusted key",
        info.store_path
    )
}

/// Verifies downloaded NAR bytes against a narinfo's signed identity.
///
/// The downloaded bytes are decompressed according to `Compression` before
/// hashing because `NarHash` authenticates the uncompressed archive. The
/// decoded length must exactly match the signed `NarSize`. A present `FileHash`
/// is also checked as an early consistency test, but it is never authoritative
/// because the narinfo signature does not cover it.
///
/// # Errors
///
/// Returns an error when a required field is absent or unsupported, a declared
/// hash is malformed or mismatched, the signed size exceeds policy,
/// decompression fails, or the decoded size differs from the signed size.
pub fn verify_nar_against_narinfo(narinfo: &str, bytes: &[u8]) -> Result<()> {
    let info = aos_nar::info::parse(narinfo).context("parsing narinfo for NAR verification")?;
    let policy_limit = crate::fetch::MAX_NAR_BYTES;
    if info.nar_size > policy_limit {
        anyhow::bail!("signed NarSize exceeds the {policy_limit}-byte NAR size limit");
    }
    let expected_size = usize::try_from(info.nar_size).context("signed NarSize is unsupported")?;

    if let Some(file_hash) = info.file_hash {
        let compressed_digest = Sha256::digest(bytes);
        if sha256_hash_matches(&file_hash, &compressed_digest) != Some(true) {
            anyhow::bail!("NAR bytes do not match the narinfo FileHash");
        }
    }

    let compression = nar_compression(&info.compression)
        .context("narinfo has a missing or unsupported Compression value")?;
    let plain = decompress_nar_bounded(
        bytes,
        compression,
        expected_size,
        MAX_NAR_DECOMPRESSION_MEMORY_BYTES,
    )?;
    if plain.len() != expected_size {
        anyhow::bail!(
            "decoded NAR size {} differs from signed NarSize {expected_size}",
            plain.len()
        );
    }
    let digest = Sha256::digest(&plain);

    if sha256_hash_matches(&info.nar_hash, &digest) != Some(true) {
        anyhow::bail!("NAR bytes do not match the narinfo's signed NarHash");
    }

    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NarCompression {
    None,
    Zstd,
    Xz,
    Lzma,
    Bzip2,
    Gzip,
}

fn nar_compression(compression: &str) -> Option<NarCompression> {
    match compression {
        "none" => Some(NarCompression::None),
        "zstd" => Some(NarCompression::Zstd),
        "xz" => Some(NarCompression::Xz),
        "lzma" => Some(NarCompression::Lzma),
        "bzip2" => Some(NarCompression::Bzip2),
        "gzip" | "gz" => Some(NarCompression::Gzip),
        _ => None,
    }
}

fn decompress_nar_bounded(
    bytes: &[u8],
    compression: NarCompression,
    output_limit: usize,
    memory_limit: u64,
) -> Result<Vec<u8>> {
    let limits = aos_archive::DecodeLimits::new(output_limit as u64).with_max_memory(memory_limit);

    match compression {
        NarCompression::None => {
            decompress_with_archive_codec(bytes, aos_archive::Codec::None, limits)
        }
        NarCompression::Zstd => {
            // Bound the zstd back-reference window independently of the signed
            // output size before ruzstd allocates its decode buffer.
            let window_size = zstd_frame_window_size(bytes)?;
            if window_size > memory_limit {
                anyhow::bail!(
                    "zstd NAR frame window size {window_size} exceeds the {memory_limit}-byte memory limit"
                );
            }
            let decoder = ruzstd::decoding::StreamingDecoder::new(bytes)
                .context("opening zstd NAR decoder")?;
            read_to_end_bounded(decoder, output_limit)
        }
        NarCompression::Xz => {
            // Use `new_stream_decoder` rather than `aos_archive::Codec::Xz`
            // (which uses `new_auto_decoder` + `TELL_NO_CHECK`) so declared
            // `xz` archives never silently decode legacy `.lzma` and remain
            // compatible with `CHECK_NONE` streams authenticated by `NarHash`.
            let stream =
                xz2::stream::Stream::new_stream_decoder(memory_limit, xz2::stream::CONCATENATED)
                    .context("opening bounded xz NAR decoder")?;
            let decoder = xz2::read::XzDecoder::new_stream(bytes, stream);
            read_to_end_bounded(decoder, output_limit)
        }
        NarCompression::Lzma => {
            let stream = xz2::stream::Stream::new_lzma_decoder(memory_limit)
                .context("opening bounded lzma NAR decoder")?;
            let decoder = xz2::read::XzDecoder::new_stream(bytes, stream);
            read_to_end_bounded(decoder, output_limit)
        }
        NarCompression::Bzip2 => {
            read_to_end_bounded(bzip2_rs::DecoderReader::new(bytes), output_limit)
        }
        NarCompression::Gzip => {
            decompress_with_archive_codec(bytes, aos_archive::Codec::Gzip, limits)
        }
    }
}

fn zstd_frame_window_size(bytes: &[u8]) -> Result<u64> {
    const ZSTD_MAGIC: u32 = 0xFD2F_B528;

    let Some(magic_bytes) = bytes.get(..4) else {
        anyhow::bail!("zstd NAR frame is truncated before magic header");
    };
    let magic = u32::from_le_bytes([
        magic_bytes[0],
        magic_bytes[1],
        magic_bytes[2],
        magic_bytes[3],
    ]);
    if magic != ZSTD_MAGIC {
        anyhow::bail!("invalid zstd NAR frame magic");
    }

    let Some(&descriptor) = bytes.get(4) else {
        anyhow::bail!("zstd NAR frame is truncated before header descriptor");
    };
    if descriptor & 0x08 != 0 {
        anyhow::bail!("zstd NAR frame sets reserved header bit");
    }
    let single_segment = descriptor & 0x20 != 0;
    if !single_segment {
        let Some(&window_descriptor) = bytes.get(5) else {
            anyhow::bail!("zstd NAR frame is truncated before window descriptor");
        };
        let exponent = u32::from(window_descriptor >> 3);
        let mantissa = u64::from(window_descriptor & 0x07);
        let window_log = 10 + exponent;
        if window_log >= u64::BITS {
            anyhow::bail!("zstd NAR frame window size overflows u64");
        }
        let base = 1_u64 << window_log;
        return base
            .checked_add((base >> 3) * mantissa)
            .ok_or_else(|| anyhow::anyhow!("zstd NAR frame window size overflows u64"));
    }

    let dict_id_len = match descriptor & 0x03 {
        0 => 0,
        1 => 1,
        2 => 2,
        _ => 4,
    };
    let fcs_len = match descriptor >> 6 {
        0 => 1,
        1 => 2,
        2 => 4,
        _ => 8,
    };
    let fcs_start = 5 + dict_id_len;
    let Some(fcs_bytes) = bytes.get(fcs_start..fcs_start + fcs_len) else {
        anyhow::bail!("zstd NAR frame is truncated before content size");
    };
    let mut content_size = 0_u64;
    for (index, &byte) in fcs_bytes.iter().enumerate() {
        content_size |= u64::from(byte) << (8 * index);
    }
    if fcs_len == 2 {
        content_size += 256;
    }
    Ok(content_size)
}

fn decompress_with_archive_codec(
    bytes: &[u8],
    codec: aos_archive::Codec,
    limits: aos_archive::DecodeLimits,
) -> Result<Vec<u8>> {
    aos_archive::decompress_to_vec(bytes, codec, limits).map_err(|error| match error {
        aos_archive::ArchiveError::ExceedsOutputLimit { limit } => {
            anyhow::anyhow!("decompressed NAR exceeds the {limit}-byte size limit")
        }
        other => anyhow::Error::new(other).context("decompressing NAR"),
    })
}

fn read_to_end_bounded<R: std::io::Read>(reader: R, size_limit: usize) -> Result<Vec<u8>> {
    aos_core::io::read_bounded(reader, size_limit).map_err(|error| match error {
        aos_core::io::BoundedReadError::ExceedsLimit { limit } => {
            anyhow::anyhow!("decompressed NAR exceeds the {limit}-byte size limit")
        }
        aos_core::io::BoundedReadError::Io(source) => {
            anyhow::Error::new(source).context("decompressing NAR")
        }
    })
}

fn sha256_hash_matches(declared: &str, digest: &[u8]) -> Option<bool> {
    if !declared.starts_with("sha256:") && !declared.starts_with("sha256-") {
        return None;
    }
    let bytes: [u8; 32] = digest.try_into().ok()?;
    let target = aos_core::Sha256Digest::from_bytes(bytes);
    Some(aos_core::Sha256Digest::parse_nix_hash(declared).is_ok_and(|parsed| parsed == target))
}

#[cfg(test)]
mod tests {
    use super::*;

    use base64::Engine as _;

    fn compress_xz(bytes: &[u8]) -> Vec<u8> {
        let mut output = Vec::new();
        lzma_rs::xz_compress(&mut std::io::Cursor::new(bytes), &mut output)
            .expect("xz fixture compression succeeds");
        output
    }

    fn compress_lzma(bytes: &[u8]) -> Vec<u8> {
        let mut output = Vec::new();
        lzma_rs::lzma_compress(&mut std::io::Cursor::new(bytes), &mut output)
            .expect("lzma fixture compression succeeds");
        output
    }

    fn narinfo_for(compression: &str, plain: &[u8], encoded: &[u8], nar_size: u64) -> String {
        let nar_hash = format!("sha256:{}", hex::encode(Sha256::digest(plain)));
        let file_hash = format!("sha256:{}", hex::encode(Sha256::digest(encoded)));

        format!(
            "StorePath: /var/lib/store/abc123-pkg\nURL: nar/abc.nar\n\
             Compression: {compression}\nFileHash: {file_hash}\nFileSize: {}\n\
             NarHash: {nar_hash}\nNarSize: {nar_size}\n",
            encoded.len()
        )
    }

    fn signed_narinfo(nar_bytes: &[u8]) -> (String, String) {
        let key = ed25519_dalek::SigningKey::from_bytes(&[9_u8; 32]);
        let trusted_key =
            aos_registry_format::sshsig::trusted_key_line("demo", &key.verifying_key());

        let mut secret = Vec::with_capacity(64);
        secret.extend_from_slice(&key.to_bytes());
        secret.extend_from_slice(key.verifying_key().as_bytes());
        let secret = base64::engine::general_purpose::STANDARD.encode(secret);
        let signer = aos_nar::cache::NarInfoSigner::from_key_content(&format!("demo:{secret}"))
            .expect("fixture signing key is valid");

        let store_path = "/var/lib/store/abc123-pkg";
        let hash = format!("sha256:{}", hex::encode(Sha256::digest(nar_bytes)));
        let size = nar_bytes.len() as i64;
        let fingerprint = aos_nar::cache::NarInfoSigner::fingerprint(store_path, &hash, size, &[]);
        let signature = signer.sign(&fingerprint).expect("fixture signing succeeds");
        let narinfo = format!(
            "StorePath: {store_path}\nURL: nar/abc.nar\nCompression: none\n\
             FileHash: {hash}\nFileSize: {size}\nNarHash: {hash}\nNarSize: {size}\nSig: {signature}\n"
        );

        (narinfo, trusted_key)
    }

    #[test]
    fn signature_requires_a_trusted_signer() {
        let (narinfo, trusted_key) = signed_narinfo(b"narbytes");

        verify_narinfo_signature(&narinfo, &[trusted_key]).expect("trusted signature verifies");
        assert!(verify_narinfo_signature(&narinfo, &[]).is_err());
    }

    #[test]
    fn archive_must_match_the_signed_nar_hash() {
        let bytes = b"narbytes";
        let (narinfo, _) = signed_narinfo(bytes);

        verify_nar_against_narinfo(&narinfo, bytes).expect("matching archive verifies");
        assert!(verify_nar_against_narinfo(&narinfo, b"tampered").is_err());
    }

    #[test]
    fn xz_and_lzma_archives_match_their_signed_size() {
        let plain = b"bounded native archive";
        for (compression, encoded) in [("xz", compress_xz(plain)), ("lzma", compress_lzma(plain))] {
            let narinfo = narinfo_for(compression, plain, &encoded, plain.len() as u64);
            verify_nar_against_narinfo(&narinfo, &encoded)
                .expect("matching compressed archive verifies");

            let wrong_size = narinfo_for(compression, plain, &encoded, plain.len() as u64 + 1);
            assert!(verify_nar_against_narinfo(&wrong_size, &encoded).is_err());
        }
    }

    #[test]
    fn signed_size_is_checked_before_decompression() {
        let policy_limit = crate::fetch::MAX_NAR_BYTES;
        let narinfo = narinfo_for("xz", b"small", b"not xz", policy_limit + 1);
        let error = verify_nar_against_narinfo(&narinfo, b"not xz")
            .expect_err("oversized signed archive is rejected");

        assert!(error.to_string().contains("signed NarSize exceeds"));
    }

    #[test]
    fn xz_and_lzma_stop_at_the_output_limit() {
        const LIMIT: usize = 64 * 1024;
        const MEMORY_LIMIT: u64 = 64 * 1024 * 1024;

        let plain = vec![b'x'; LIMIT + 1];
        let xz = compress_xz(&plain);
        let lzma = compress_lzma(&plain);

        assert!(decompress_nar_bounded(&xz, NarCompression::Xz, LIMIT, MEMORY_LIMIT).is_err());
        assert!(decompress_nar_bounded(&lzma, NarCompression::Lzma, LIMIT, MEMORY_LIMIT).is_err());
    }

    #[test]
    fn xz_input_is_not_retried_as_legacy_lzma() {
        let lzma = compress_lzma(b"legacy payload");

        assert!(decompress_nar_bounded(&lzma, NarCompression::Xz, 1024, 64 * 1024 * 1024).is_err());
        assert_eq!(
            decompress_nar_bounded(&lzma, NarCompression::Lzma, 1024, 64 * 1024 * 1024)
                .expect("declared lzma payload decodes"),
            b"legacy payload"
        );
    }

    #[test]
    fn hash_encodings_match_sha256() {
        let digest =
            hex::decode("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
                .expect("fixture digest is valid hex");

        assert_eq!(
            sha256_hash_matches(
                "sha256:1b8m03r63zqhnjf7l5wnldhh7c134ap5vpj0850ymkq1iyzicy5s",
                &digest
            ),
            Some(true)
        );
    }

    #[test]
    fn zstd_enforces_output_and_window_memory_bounds() {
        use std::io::Write as _;

        // Build a zstd frame requesting a 4 MiB window (window_log = 22).
        let payload = vec![b'z'; 64 * 1024];
        let mut encoder = zstd::Encoder::new(Vec::new(), 1).expect("zstd encoder opens");
        encoder.window_log(22).expect("window_log sets");
        encoder.write_all(&payload).expect("payload writes");
        let compressed = encoder.finish().expect("zstd frame finishes");

        // A 1 MiB memory limit (window_log_max = 20) rejects the 4 MiB window.
        assert!(
            decompress_nar_bounded(
                &compressed,
                NarCompression::Zstd,
                payload.len(),
                1024 * 1024,
            )
            .is_err()
        );

        // An 8 MiB memory limit (window_log_max = 23) accepts the same frame.
        assert_eq!(
            decompress_nar_bounded(
                &compressed,
                NarCompression::Zstd,
                payload.len(),
                8 * 1024 * 1024,
            )
            .expect("frame within window bound decodes"),
            payload
        );

        // Output limit is enforced before decoding past the cap.
        assert!(
            decompress_nar_bounded(
                &compressed,
                NarCompression::Zstd,
                payload.len() - 1,
                8 * 1024 * 1024,
            )
            .is_err()
        );
    }
}
