//! Streaming authenticating reader for pinned byte ranges inside pack files.
//!
//! [`PackedBlobSource`] holds a cloned file descriptor so open readers remain
//! insulated from concurrent repacks that unlink superseded pack names after
//! switching the B-tree root.

use std::fs::File;
use std::io::{self, Read};
use std::sync::Arc;

use super::pack_io::invalid_pack_data;
use crate::content_store::{BlobSource, ContentId, StoreError, content_hasher, read_at_retry};

pub(super) struct PackedBlobSource {
    file: Arc<File>,
    id: ContentId,
    offset: u64,
    logical_length: u64,
}

impl PackedBlobSource {
    pub(super) const fn new(
        file: Arc<File>,
        id: ContentId,
        offset: u64,
        logical_length: u64,
    ) -> Self {
        Self {
            file,
            id,
            offset,
            logical_length,
        }
    }
}

impl BlobSource for PackedBlobSource {
    fn logical_length(&self) -> u64 {
        self.logical_length
    }

    fn open(&self) -> Result<Box<dyn Read + Send>, StoreError> {
        Ok(Box::new(PackedAuthenticatingReader {
            file: Arc::clone(&self.file),
            id: self.id,
            offset: self.offset,
            logical_length: self.logical_length,
            position: 0,
            hasher: content_hasher(
                self.id.kind(),
                self.id.schema_version(),
                self.logical_length,
            ),
            finalized: false,
        }))
    }
}

struct PackedAuthenticatingReader {
    file: Arc<File>,
    id: ContentId,
    offset: u64,
    logical_length: u64,
    position: u64,
    hasher: blake3::Hasher,
    finalized: bool,
}

impl Read for PackedAuthenticatingReader {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() || self.finalized {
            return Ok(0);
        }
        if self.position < self.logical_length {
            let remaining = self.logical_length - self.position;
            let limit = usize::try_from(remaining.min(output.len() as u64))
                .map_err(|_| invalid_pack_data())?;
            let read = read_at_retry(
                &self.file,
                &mut output[..limit],
                self.offset + self.position,
            )?;
            if read == 0 {
                return Err(invalid_pack_data());
            }
            self.hasher.update(&output[..read]);
            self.position += read as u64;
            return Ok(read);
        }
        if *self.hasher.finalize().as_bytes() != self.id.digest() {
            return Err(invalid_pack_data());
        }
        self.finalized = true;
        Ok(0)
    }
}
