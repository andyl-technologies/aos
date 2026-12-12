//! Independent verification of Linux appended module signatures.
//!
//! Linux stores a detached PKCS#7 object immediately before a fixed magic
//! trailer. The finalizer requires the signed module to preserve every
//! unsigned byte, parses the trailer with checked arithmetic, and asks the
//! assembly-pinned OpenSSL to verify the PKCS#7 object against only the
//! captured module certificate.

use std::path::Path;

use anyhow::{Context as _, Result, bail};

use crate::io_util::{files_equal_bytes_async, path_text, read_chunk_or_eof, write_new_async};
use crate::tools::PinnedTool;

const MODULE_SIGNATURE_MAGIC: &[u8] = b"~Module signature appended~\n";
const MODULE_SIGNATURE_HEADER_BYTES: usize = 12;
const PKCS7_ID_TYPE: u8 = 2;
const MAX_PKCS7_BYTES: usize = 4 * 1024 * 1024;
const MAX_MODULE_TRAILER_BYTES: usize =
    MAX_PKCS7_BYTES + 255 + 255 + MODULE_SIGNATURE_HEADER_BYTES + MODULE_SIGNATURE_MAGIC.len();
const STREAM_CHUNK_BYTES: usize = 64 * 1024;

/// Verifies a provider-produced signed module against its exact predecessor.
///
/// # Errors
///
/// Returns an error when the signed module changes predecessor bytes, carries
/// a malformed or oversized trailer, uses a non-PKCS#7 signature, or fails
/// cryptographic verification against `certificate`.
pub async fn verify_signed_module(
    unsigned: &Path,
    signed: &Path,
    certificate: &Path,
    openssl: &PinnedTool,
    scratch: &Path,
) -> Result<()> {
    let unsigned_owned = unsigned.to_path_buf();
    let signed_owned = signed.to_path_buf();
    let pkcs7 =
        tokio::task::spawn_blocking(move || extract_appended_pkcs7(&unsigned_owned, &signed_owned))
            .await
            .context("joining module signature extraction worker")??;

    let signature_path = scratch.join("module-signature.der");
    let verified_path = scratch.join("verified-module-content");
    write_new_async(&signature_path, pkcs7).await?;
    let _ = openssl
        .run(
            [
                "cms",
                "-verify",
                "-binary",
                "-inform",
                "DER",
                "-in",
                path_text(&signature_path)?,
                "-content",
                path_text(unsigned)?,
                "-nointern",
                "-certfile",
                path_text(certificate)?,
                "-noverify",
                "-out",
                path_text(&verified_path)?,
            ],
            0,
        )
        .await?;
    if !files_equal_bytes_async(&verified_path, unsigned).await? {
        bail!("OpenSSL recovered content differs from the unsigned module");
    }
    tokio::fs::remove_file(signature_path).await?;
    tokio::fs::remove_file(verified_path).await?;
    Ok(())
}

fn extract_appended_pkcs7(unsigned: &Path, signed: &Path) -> Result<Vec<u8>> {
    let mut unsigned_file = aos_fs::open_regular_nofollow(unsigned, false)
        .with_context(|| format!("opening unsigned module {}", unsigned.display()))?;
    let mut signed_file = aos_fs::open_regular_nofollow(signed, false)
        .with_context(|| format!("opening signed module {}", signed.display()))?;

    let unsigned_len = unsigned_file
        .metadata()
        .with_context(|| format!("inspecting unsigned module {}", unsigned.display()))?
        .len();
    let signed_len = signed_file
        .metadata()
        .with_context(|| format!("inspecting signed module {}", signed.display()))?
        .len();
    if signed_len < unsigned_len {
        bail!("module signer changed bytes preceding the appended signature");
    }
    let trailer_len = signed_len - unsigned_len;
    if trailer_len > MAX_MODULE_TRAILER_BYTES as u64 {
        bail!("module PKCS#7 signature is empty or oversized");
    }

    let mut unsigned_buf = vec![0_u8; STREAM_CHUNK_BYTES];
    let mut signed_buf = vec![0_u8; STREAM_CHUNK_BYTES];
    let mut remaining = unsigned_len;
    while remaining > 0 {
        let to_read =
            usize::try_from(remaining.min(STREAM_CHUNK_BYTES as u64)).unwrap_or(STREAM_CHUNK_BYTES);
        let unsigned_read = read_chunk_or_eof(&mut unsigned_file, &mut unsigned_buf[..to_read])
            .with_context(|| format!("reading unsigned module {}", unsigned.display()))?;
        let signed_read = read_chunk_or_eof(&mut signed_file, &mut signed_buf[..to_read])
            .with_context(|| format!("reading signed module {}", signed.display()))?;
        if unsigned_read != to_read
            || signed_read != to_read
            || unsigned_buf[..to_read] != signed_buf[..to_read]
        {
            bail!("module signer changed bytes preceding the appended signature");
        }
        remaining -= to_read as u64;
    }

    let trailer = aos_fs::read_bounded(&mut signed_file, MAX_MODULE_TRAILER_BYTES)
        .with_context(|| format!("reading signed module trailer {}", signed.display()))?;
    Ok(appended_pkcs7(&trailer, 0)?.to_vec())
}

fn appended_pkcs7(bytes: &[u8], unsigned_length: usize) -> Result<&[u8]> {
    let magic_start = bytes
        .len()
        .checked_sub(MODULE_SIGNATURE_MAGIC.len())
        .context("signed module is shorter than its magic trailer")?;
    if &bytes[magic_start..] != MODULE_SIGNATURE_MAGIC {
        bail!("signed module lacks the Linux module-signature trailer");
    }
    let header_start = magic_start
        .checked_sub(MODULE_SIGNATURE_HEADER_BYTES)
        .context("signed module is shorter than its signature header")?;
    let header = &bytes[header_start..magic_start];
    let signer_length = usize::from(header[3]);
    let key_id_length = usize::from(header[4]);
    if header[2] != PKCS7_ID_TYPE || header[5..8] != [0, 0, 0] {
        bail!("module signer returned an unsupported signature header");
    }
    let signature_length = usize::try_from(u32::from_be_bytes([
        header[8], header[9], header[10], header[11],
    ]))?;
    if signature_length == 0 || signature_length > MAX_PKCS7_BYTES {
        bail!("module PKCS#7 signature is empty or oversized");
    }
    let payload_bytes = signer_length
        .checked_add(key_id_length)
        .and_then(|length| length.checked_add(signature_length))
        .context("module signature length overflow")?;
    let payload_start = header_start
        .checked_sub(payload_bytes)
        .context("module signature lengths exceed the signed file")?;
    if payload_start != unsigned_length {
        bail!("module signature does not immediately follow the unsigned predecessor");
    }
    let signature_start = payload_start
        .checked_add(signer_length)
        .and_then(|offset| offset.checked_add(key_id_length))
        .context("module signature offset overflow")?;
    Ok(&bytes[signature_start..header_start])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_bounded_appended_pkcs7_object() -> Result<()> {
        let unsigned = b"module";
        let signature = b"der";
        let mut bytes = unsigned.to_vec();
        bytes.extend_from_slice(signature);
        bytes.extend_from_slice(&[0, 0, PKCS7_ID_TYPE, 0, 0, 0, 0, 0]);
        bytes.extend_from_slice(&u32::try_from(signature.len())?.to_be_bytes());
        bytes.extend_from_slice(MODULE_SIGNATURE_MAGIC);
        assert_eq!(appended_pkcs7(&bytes, unsigned.len())?, signature);
        Ok(())
    }

    #[test]
    fn rejects_changed_predecessor_boundary() -> Result<()> {
        let mut bytes = b"moduleder".to_vec();
        bytes.extend_from_slice(&[0, 0, PKCS7_ID_TYPE, 0, 0, 0, 0, 0]);
        bytes.extend_from_slice(&3_u32.to_be_bytes());
        bytes.extend_from_slice(MODULE_SIGNATURE_MAGIC);
        assert!(appended_pkcs7(&bytes, 5).is_err());
        Ok(())
    }
}
