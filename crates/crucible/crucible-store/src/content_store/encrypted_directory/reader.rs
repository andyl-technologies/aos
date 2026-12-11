//! Streaming decryption and whole-object authentication for encrypted leaves.
//!
//! [`EncryptedDirectoryBlobSource`] decrypts fixed-size AES-256-GCM chunks on
//! demand, optionally decodes a bounded Zstandard frame, and feeds every
//! plaintext byte through [`AuthenticatingEncryptedReader`] so even bounded
//! range reads verify the full logical [`ContentId`] before reporting EOF.

use std::fs::File;
use std::io::Read;
use std::sync::Arc;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use zeroize::Zeroizing;

use super::format::{
    AES_GCM_TAG_BYTES, ENCRYPTED_CHUNK_BYTES, EncryptedObjectEncoding, EncryptedObjectHeader,
    MAXIMUM_DECOMPRESSION_WINDOW_LOG, chunk_aad, chunk_nonce, derived_aes_key,
    invalid_encrypted_data, read_exact_at,
};
use super::key_state::StoreEncryptionKey;
use crate::content_store::{
    BlobSource, ByteRange, ContentId, StoreError, content_hasher, read_retry,
};

pub(super) struct EncryptedDirectoryBlobSource {
    file: Arc<File>,
    id: ContentId,
    header: EncryptedObjectHeader,
    range: ByteRange,
    key: Arc<StoreEncryptionKey>,
}

impl EncryptedDirectoryBlobSource {
    pub(super) const fn new(
        file: Arc<File>,
        id: ContentId,
        header: EncryptedObjectHeader,
        range: ByteRange,
        key: Arc<StoreEncryptionKey>,
    ) -> Self {
        Self {
            file,
            id,
            header,
            range,
            key,
        }
    }
}

impl BlobSource for EncryptedDirectoryBlobSource {
    fn logical_length(&self) -> u64 {
        self.range.length
    }

    fn open(&self) -> Result<Box<dyn Read + Send>, StoreError> {
        let decrypted = EncryptedPlaintextReader::new(
            Arc::clone(&self.file),
            self.id,
            self.header,
            Arc::clone(&self.key),
        )?;
        let plaintext: Box<dyn Read + Send> = match self.header.encoding {
            EncryptedObjectEncoding::Plaintext => Box::new(decrypted),
            EncryptedObjectEncoding::Zstandard => {
                let mut decoder =
                    zstd::stream::read::Decoder::new(decrypted).map_err(|source| {
                        StoreError::StreamIo {
                            operation: "open-compressed-encrypted-object-decoder",
                            source,
                        }
                    })?;
                decoder
                    .window_log_max(MAXIMUM_DECOMPRESSION_WINDOW_LOG)
                    .map_err(|source| StoreError::StreamIo {
                        operation: "configure-compressed-encrypted-object-decoder",
                        source,
                    })?;
                Box::new(decoder)
            }
        };
        Ok(Box::new(AuthenticatingEncryptedReader::new(
            plaintext,
            self.id,
            self.header.logical_length,
            self.range,
        )))
    }
}

struct EncryptedPlaintextReader {
    file: Arc<File>,
    id: ContentId,
    header: EncryptedObjectHeader,
    cipher: Aes256Gcm,
    key: Arc<StoreEncryptionKey>,
    chunk_index: u32,
    remaining: u64,
    physical_offset: u64,
    plaintext: Zeroizing<Vec<u8>>,
    plaintext_offset: usize,
    finished: bool,
}

impl EncryptedPlaintextReader {
    fn new(
        file: Arc<File>,
        id: ContentId,
        header: EncryptedObjectHeader,
        key: Arc<StoreEncryptionKey>,
    ) -> Result<Self, StoreError> {
        let aes_key = derived_aes_key(key.bytes());
        let cipher =
            Aes256Gcm::new_from_slice(&*aes_key).map_err(|_| StoreError::InvalidComposition {
                reason: "encrypted store AES-256 key construction failed",
            })?;
        Ok(Self {
            file,
            id,
            header,
            cipher,
            key,
            chunk_index: 0,
            remaining: header.payload_length,
            physical_offset: header.encoding.header_bytes(),
            plaintext: Zeroizing::new(Vec::new()),
            plaintext_offset: 0,
            finished: false,
        })
    }

    fn load_chunk(&mut self) -> std::io::Result<()> {
        let plaintext_length = self.remaining.min(ENCRYPTED_CHUNK_BYTES);
        let ciphertext_length = plaintext_length
            .checked_add(AES_GCM_TAG_BYTES)
            .and_then(|length| usize::try_from(length).ok())
            .ok_or_else(invalid_encrypted_data)?;
        let mut ciphertext = vec![0_u8; ciphertext_length];
        read_exact_at(&self.file, &mut ciphertext, self.physical_offset)
            .map_err(|_| invalid_encrypted_data())?;
        let last = self.remaining == plaintext_length;
        let nonce = chunk_nonce(self.key.bytes(), self.id, self.chunk_index, self.header);
        let aad = chunk_aad(
            self.id,
            self.header,
            self.chunk_index,
            last,
            plaintext_length,
        )
        .map_err(|_| invalid_encrypted_data())?;
        self.plaintext = Zeroizing::new(
            self.cipher
                .decrypt(
                    Nonce::from_slice(&nonce),
                    Payload {
                        msg: &ciphertext,
                        aad: &aad,
                    },
                )
                .map_err(|_| invalid_encrypted_data())?,
        );
        if self.plaintext.len() as u64 != plaintext_length {
            return Err(invalid_encrypted_data());
        }
        self.plaintext_offset = 0;
        self.remaining -= plaintext_length;
        self.physical_offset = self
            .physical_offset
            .checked_add(ciphertext_length as u64)
            .ok_or_else(invalid_encrypted_data)?;
        self.finished = last;
        if !last {
            self.chunk_index = self
                .chunk_index
                .checked_add(1)
                .ok_or_else(invalid_encrypted_data)?;
        }
        Ok(())
    }
}

impl Read for EncryptedPlaintextReader {
    fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        loop {
            if self.plaintext_offset < self.plaintext.len() {
                let available = self.plaintext.len() - self.plaintext_offset;
                let copied = available.min(output.len());
                output[..copied].copy_from_slice(
                    &self.plaintext[self.plaintext_offset..self.plaintext_offset + copied],
                );
                self.plaintext_offset += copied;
                return Ok(copied);
            }
            if self.finished {
                return Ok(0);
            }
            self.load_chunk()?;
        }
    }
}

struct AuthenticatingEncryptedReader {
    reader: Box<dyn Read + Send>,
    id: ContentId,
    logical_length: u64,
    range: ByteRange,
    scan_offset: u64,
    output_offset: u64,
    hasher: blake3::Hasher,
    finalized: bool,
}

impl AuthenticatingEncryptedReader {
    fn new(
        reader: Box<dyn Read + Send>,
        id: ContentId,
        logical_length: u64,
        range: ByteRange,
    ) -> Self {
        Self {
            reader,
            id,
            logical_length,
            range,
            scan_offset: 0,
            output_offset: 0,
            hasher: content_hasher(id.kind(), id.schema_version(), logical_length),
            finalized: false,
        }
    }

    fn scan_until(&mut self, target: u64) -> std::io::Result<()> {
        let mut buffer = [0_u8; 64 * 1024];
        while self.scan_offset < target {
            let remaining = target - self.scan_offset;
            let limit = usize::try_from(remaining.min(buffer.len() as u64))
                .map_err(|_| invalid_encrypted_data())?;
            let read = read_retry(&mut self.reader, &mut buffer[..limit])?;
            if read == 0 {
                return Err(invalid_encrypted_data());
            }
            self.hasher.update(&buffer[..read]);
            self.scan_offset += read as u64;
        }
        Ok(())
    }

    fn finalize(&mut self) -> std::io::Result<()> {
        self.scan_until(self.logical_length)?;
        let mut extra = [0_u8; 1];
        if read_retry(&mut self.reader, &mut extra)? != 0
            || *self.hasher.finalize().as_bytes() != self.id.digest()
        {
            return Err(invalid_encrypted_data());
        }
        self.finalized = true;
        Ok(())
    }
}

impl Read for AuthenticatingEncryptedReader {
    fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
        if output.is_empty() || self.finalized {
            return Ok(0);
        }
        self.scan_until(self.range.offset)?;
        if self.output_offset < self.range.length {
            let remaining = self.range.length - self.output_offset;
            let limit = usize::try_from(remaining.min(output.len() as u64))
                .map_err(|_| invalid_encrypted_data())?;
            let read = read_retry(&mut self.reader, &mut output[..limit])?;
            if read == 0 {
                return Err(invalid_encrypted_data());
            }
            self.hasher.update(&output[..read]);
            self.scan_offset += read as u64;
            self.output_offset += read as u64;
            return Ok(read);
        }
        self.finalize()?;
        Ok(0)
    }
}
