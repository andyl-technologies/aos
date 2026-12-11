//! Physical header grammar, AES-256-GCM chunk derivation, and writer helpers.
//!
//! This module owns the on-disk record framing for both plaintext-encrypted
//! (`CRUCE001`) and compressed-encrypted (`CRUCC001`) directory objects, plus
//! the domain-separated key, nonce, and associated-data derivations shared by
//! writers and readers.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::Arc;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use rustix::fs::{Mode, OFlags, open};
use zeroize::Zeroizing;

use super::compressed::{compressed_header_authenticator, maximum_compressed_length};
use crate::content_store::{
    BlobHandle, ContentId, StoreError, content_hasher, read_at_retry, read_retry,
};

const ENCRYPTED_OBJECT_MAGIC: &[u8; 8] = b"CRUCE001";
const COMPRESSED_ENCRYPTED_OBJECT_MAGIC: &[u8; 8] = b"CRUCC001";
const ENCRYPTED_OBJECT_HEADER_BYTES: u64 = 52;
const COMPRESSED_ENCRYPTED_OBJECT_HEADER_BYTES: u64 = 92;
pub(super) const ENCRYPTED_CHUNK_BYTES: u64 = 64 * 1024;
pub(super) const AES_GCM_TAG_BYTES: u64 = 16;
pub(super) const MAXIMUM_DECOMPRESSION_WINDOW_LOG: u32 = 23;
const AES_KEY_DOMAIN: &[u8] = b"crucible.content-store.encrypted-aes-key.v1";
const CHUNK_NONCE_DOMAIN: &[u8] = b"crucible.content-store.encrypted-chunk-nonce.v1";
const CHUNK_AAD_DOMAIN: &[u8] = b"crucible.content-store.encrypted-chunk-aad.v1";
const COMPRESSED_CHUNK_NONCE_DOMAIN: &[u8] =
    b"crucible.content-store.compressed-encrypted-chunk-nonce.v1";
const COMPRESSED_CHUNK_AAD_DOMAIN: &[u8] =
    b"crucible.content-store.compressed-encrypted-chunk-aad.v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum EncryptedObjectEncoding {
    Plaintext,
    Zstandard,
}

impl EncryptedObjectEncoding {
    pub(super) const fn magic(self) -> &'static [u8; 8] {
        match self {
            Self::Plaintext => ENCRYPTED_OBJECT_MAGIC,
            Self::Zstandard => COMPRESSED_ENCRYPTED_OBJECT_MAGIC,
        }
    }

    pub(super) const fn header_bytes(self) -> u64 {
        match self {
            Self::Plaintext => ENCRYPTED_OBJECT_HEADER_BYTES,
            Self::Zstandard => COMPRESSED_ENCRYPTED_OBJECT_HEADER_BYTES,
        }
    }

    const fn nonce_domain(self) -> &'static [u8] {
        match self {
            Self::Plaintext => CHUNK_NONCE_DOMAIN,
            Self::Zstandard => COMPRESSED_CHUNK_NONCE_DOMAIN,
        }
    }

    const fn aad_domain(self) -> &'static [u8] {
        match self {
            Self::Plaintext => CHUNK_AAD_DOMAIN,
            Self::Zstandard => COMPRESSED_CHUNK_AAD_DOMAIN,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct EncryptedObjectHeader {
    pub(super) logical_length: u64,
    pub(super) payload_length: u64,
    pub(super) key_id_binding: [u8; 32],
    pub(super) encoding: EncryptedObjectEncoding,
}

pub(super) fn write_encrypted_header(
    file: &mut File,
    id: ContentId,
    header: EncryptedObjectHeader,
    key: &[u8; 32],
) -> Result<(), StoreError> {
    file.seek(SeekFrom::Start(0))
        .and_then(|_| file.write_all(header.encoding.magic()))
        .and_then(|()| file.write_all(&header.logical_length.to_be_bytes()))
        .and_then(|()| match header.encoding {
            EncryptedObjectEncoding::Plaintext => Ok(()),
            EncryptedObjectEncoding::Zstandard => {
                file.write_all(&header.payload_length.to_be_bytes())
            }
        })
        .and_then(|()| file.write_all(&(ENCRYPTED_CHUNK_BYTES as u32).to_be_bytes()))
        .and_then(|()| file.write_all(&header.key_id_binding))
        .and_then(|()| match header.encoding {
            EncryptedObjectEncoding::Plaintext => Ok(()),
            EncryptedObjectEncoding::Zstandard => {
                file.write_all(&compressed_header_authenticator(key, id, header))
            }
        })
        .map_err(|source| StoreError::StreamIo {
            operation: "write-encrypted-object-header",
            source,
        })
}

pub(super) fn open_encrypted_object(
    path: &Path,
    id: ContentId,
    maximum_logical_object_bytes: u64,
    expected_key_id_binding: [u8; 32],
    expected_encoding: EncryptedObjectEncoding,
    key: &[u8; 32],
) -> Result<(Arc<File>, EncryptedObjectHeader), StoreError> {
    let descriptor = match open(
        path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    ) {
        Ok(descriptor) => descriptor,
        Err(source) if source == rustix::io::Errno::NOENT => {
            return Err(StoreError::NotFound { id });
        }
        Err(source) => {
            return Err(StoreError::Io {
                operation: "open-encrypted-object",
                path: path.to_path_buf(),
                source: std::io::Error::from_raw_os_error(source.raw_os_error()),
            });
        }
    };
    let file = File::from(descriptor);
    let metadata = file.metadata().map_err(|source| StoreError::Io {
        operation: "inspect-encrypted-object",
        path: path.to_path_buf(),
        source,
    })?;
    if !metadata.file_type().is_file() {
        return Err(StoreError::InvalidComposition {
            reason: "encrypted object placement is not a regular file",
        });
    }
    let physical_length = metadata.len();
    let header_bytes = expected_encoding.header_bytes();
    let mut bytes = [0_u8; COMPRESSED_ENCRYPTED_OBJECT_HEADER_BYTES as usize];
    let header_length = usize::try_from(header_bytes).map_err(|_| StoreError::Quota)?;
    read_exact_at(&file, &mut bytes[..header_length], 0).map_err(|_| StoreError::Corrupt { id })?;
    if &bytes[..8] != expected_encoding.magic() {
        return Err(StoreError::Corrupt { id });
    }
    let logical_length = u64::from_be_bytes(
        bytes[8..16]
            .try_into()
            .map_err(|_| StoreError::Corrupt { id })?,
    );
    let (payload_length, chunk_offset, binding_offset) = match expected_encoding {
        EncryptedObjectEncoding::Plaintext => (logical_length, 16, 20),
        EncryptedObjectEncoding::Zstandard => {
            let compressed_length = u64::from_be_bytes(
                bytes[16..24]
                    .try_into()
                    .map_err(|_| StoreError::Corrupt { id })?,
            );
            (compressed_length, 24, 28)
        }
    };
    let chunk_bytes = u32::from_be_bytes(
        bytes[chunk_offset..chunk_offset + 4]
            .try_into()
            .map_err(|_| StoreError::Corrupt { id })?,
    );
    let key_id_binding = bytes[binding_offset..binding_offset + 32]
        .try_into()
        .map_err(|_| StoreError::Corrupt { id })?;
    let header = EncryptedObjectHeader {
        logical_length,
        payload_length,
        key_id_binding,
        encoding: expected_encoding,
    };
    let header_authentication_failed = if expected_encoding == EncryptedObjectEncoding::Zstandard {
        let observed: [u8; 32] = bytes[binding_offset + 32..binding_offset + 64]
            .try_into()
            .map_err(|_| StoreError::Corrupt { id })?;
        !constant_time_equal_32(&compressed_header_authenticator(key, id, header), &observed)
    } else {
        false
    };
    if header_authentication_failed
        || logical_length > maximum_logical_object_bytes
        || (expected_encoding == EncryptedObjectEncoding::Zstandard
            && (payload_length == 0
                || maximum_compressed_length(logical_length)
                    .is_none_or(|maximum| payload_length > maximum)))
        || chunk_bytes != ENCRYPTED_CHUNK_BYTES as u32
        || key_id_binding != expected_key_id_binding
        || encrypted_physical_length(header_bytes, payload_length) != Some(physical_length)
    {
        return Err(StoreError::Corrupt { id });
    }
    Ok((Arc::new(file), header))
}

pub(super) fn encrypt_source(
    id: ContentId,
    source: &BlobHandle,
    header: EncryptedObjectHeader,
    key: &[u8; 32],
    output: &mut File,
) -> Result<(), StoreError> {
    let aes_key = derived_aes_key(key);
    let cipher =
        Aes256Gcm::new_from_slice(&*aes_key).map_err(|_| StoreError::InvalidComposition {
            reason: "encrypted store AES-256 key construction failed",
        })?;
    let mut reader = source.open()?;
    let mut remaining = header.logical_length;
    let mut chunk_index = 0_u32;
    let mut hasher = content_hasher(id.kind(), id.schema_version(), header.logical_length);
    loop {
        let plaintext_length = remaining.min(ENCRYPTED_CHUNK_BYTES);
        let capacity = usize::try_from(plaintext_length).map_err(|_| StoreError::Quota)?;
        let mut plaintext = Zeroizing::new(vec![0_u8; capacity]);
        read_source_exact(
            &mut reader,
            &mut plaintext,
            header.logical_length,
            header.logical_length - remaining,
        )?;
        hasher.update(&plaintext);
        remaining -= plaintext_length;
        let last = remaining == 0;
        let nonce = chunk_nonce(key, id, chunk_index, header);
        let aad = chunk_aad(id, header, chunk_index, last, plaintext_length)?;
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| StoreError::InvalidComposition {
                reason: "encrypted store chunk encryption failed",
            })?;
        output
            .write_all(&ciphertext)
            .map_err(|source| StoreError::StreamIo {
                operation: "write-encrypted-object-chunk",
                source,
            })?;
        if last {
            break;
        }
        chunk_index = chunk_index.checked_add(1).ok_or(StoreError::Quota)?;
    }
    let mut extra = [0_u8; 1];
    let has_extra = read_retry(&mut reader, &mut extra).map_err(|source| StoreError::StreamIo {
        operation: "verify-encrypted-source-length",
        source,
    })? != 0;
    if has_extra {
        return Err(StoreError::InvalidSourceLength {
            declared: header.logical_length,
            observed: header.logical_length.saturating_add(1),
        });
    }
    if *hasher.finalize().as_bytes() != id.digest() {
        return Err(StoreError::Corrupt { id });
    }
    Ok(())
}

fn read_source_exact(
    reader: &mut dyn Read,
    mut output: &mut [u8],
    declared: u64,
    already_read: u64,
) -> Result<(), StoreError> {
    let mut observed = 0_u64;
    while !output.is_empty() {
        let read = read_retry(reader, output).map_err(|source| StoreError::StreamIo {
            operation: "read-encrypted-object-source",
            source,
        })?;
        if read == 0 {
            return Err(StoreError::InvalidSourceLength {
                declared,
                observed: already_read.saturating_add(observed),
            });
        }
        observed += read as u64;
        output = &mut output[read..];
    }
    Ok(())
}

pub(super) fn derived_aes_key(key: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut hasher = blake3::Hasher::new_keyed(key);
    hasher.update(AES_KEY_DOMAIN);
    Zeroizing::new(*hasher.finalize().as_bytes())
}

fn encrypted_physical_length(header_bytes: u64, payload_length: u64) -> Option<u64> {
    let chunks = if payload_length == 0 {
        1
    } else {
        payload_length.checked_add(ENCRYPTED_CHUNK_BYTES - 1)? / ENCRYPTED_CHUNK_BYTES
    };
    header_bytes
        .checked_add(payload_length)?
        .checked_add(chunks.checked_mul(AES_GCM_TAG_BYTES)?)
}

pub(super) fn chunk_nonce(
    key: &[u8; 32],
    id: ContentId,
    chunk_index: u32,
    header: EncryptedObjectHeader,
) -> [u8; 12] {
    let mut hasher = blake3::Hasher::new_keyed(key);
    hasher.update(header.encoding.nonce_domain());
    if header.encoding == EncryptedObjectEncoding::Zstandard {
        hasher.update(&header.key_id_binding);
    }
    hasher.update(id.encode().as_bytes());
    hasher.update(&chunk_index.to_be_bytes());
    let mut nonce = [0_u8; 12];
    nonce.copy_from_slice(&hasher.finalize().as_bytes()[..12]);
    nonce
}

pub(super) fn chunk_aad(
    id: ContentId,
    header: EncryptedObjectHeader,
    chunk_index: u32,
    last: bool,
    plaintext_length: u64,
) -> Result<Vec<u8>, StoreError> {
    let encoded_id = id.encode();
    let id_length = u16::try_from(encoded_id.len()).map_err(|_| StoreError::Quota)?;
    let aad_domain = header.encoding.aad_domain();
    let mut aad =
        Vec::with_capacity(aad_domain.len() + 2 + encoded_id.len() + 8 + 4 + 32 + 4 + 1 + 8);
    aad.extend_from_slice(aad_domain);
    aad.extend_from_slice(&id_length.to_be_bytes());
    aad.extend_from_slice(encoded_id.as_bytes());
    aad.extend_from_slice(&header.logical_length.to_be_bytes());
    aad.extend_from_slice(&(ENCRYPTED_CHUNK_BYTES as u32).to_be_bytes());
    aad.extend_from_slice(&header.key_id_binding);
    aad.extend_from_slice(&chunk_index.to_be_bytes());
    aad.push(u8::from(last));
    aad.extend_from_slice(&plaintext_length.to_be_bytes());
    Ok(aad)
}

pub(super) fn invalid_encrypted_data() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        "encrypted content authentication failed",
    )
}

pub(super) fn constant_time_equal_32(left: &[u8; 32], right: &[u8; 32]) -> bool {
    left.iter()
        .zip(right)
        .fold(0_u8, |difference, (left, right)| {
            difference | (left ^ right)
        })
        == 0
}

pub(super) fn read_exact_at(
    file: &File,
    mut output: &mut [u8],
    mut offset: u64,
) -> std::io::Result<()> {
    while !output.is_empty() {
        let read = read_at_retry(file, output, offset)?;
        if read == 0 {
            return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof));
        }
        offset = offset
            .checked_add(read as u64)
            .ok_or_else(invalid_encrypted_data)?;
        output = &mut output[read..];
    }
    Ok(())
}
