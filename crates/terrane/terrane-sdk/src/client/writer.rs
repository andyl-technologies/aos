//! Streaming write sessions ([`WriteSession`]) unifying Direct object-store
//! delta-pack uploads and HTTP Gateway WAL pack uploads.

use std::fmt;
use std::sync::Arc;

#[cfg(feature = "gateway")]
use terrane_core::base::{ContentRef, Digest, Kind};
#[cfg(feature = "gateway")]
use terrane_core::chunker::{ChunkerProfile, StreamingChunker};
#[cfg(feature = "gateway")]
use terrane_core::content::{CborManifestCodec, Manifest, ManifestCodec as _};
#[cfg(feature = "gateway")]
use terrane_core::ident::object_id;
#[cfg(feature = "gateway")]
use terrane_pack::{PackBody, PackCodec, PackFlag, ZstdCodec as _, close_pack};
use tokio::io::AsyncRead;
#[cfg(feature = "gateway")]
use tokio::io::AsyncReadExt as _;

use crate::client::transport::{
    BlobReceipt, SealedDelta, UploadedPackRef, WriteSessionBackend, WriteTransport,
};
#[cfg(feature = "gateway")]
use crate::error::ErrorKind;
use crate::error::{Error, Result};
use crate::types::ids::{BlobId, ObjectDigest, ObjectKind, PackId};
use crate::types::naming::{Domain, WriterId};

/// Read buffer size (64 KiB) used when streaming into Gateway delta packs.
#[cfg(feature = "gateway")]
const GATEWAY_STREAM_READ_BUF: usize = 64 * 1024;

/// Active streaming write session uploading deduplicated `TRNPACK` delta packs
/// into `<domain>/wal/<writer>/packs/`.
///
/// Create a session via [`crate::TerraneClient::begin_write`] or
/// [`crate::DomainClient::begin_write`], stream blobs and objects into it, call
/// [`Self::finish`] to obtain a [`SealedDelta`], and bind that delta into the
/// catalog via [`crate::TerraneClient::publish_wal`].
pub struct WriteSession {
    domain: Domain,
    writer_id: WriterId,
    backend: WriteSessionBackend,
    write_transport: Arc<dyn WriteTransport>,
}

impl WriteSession {
    pub(crate) fn new(
        domain: Domain,
        writer_id: WriterId,
        backend: WriteSessionBackend,
        write_transport: Arc<dyn WriteTransport>,
    ) -> Self {
        Self {
            domain,
            writer_id,
            backend,
            write_transport,
        }
    }

    #[allow(dead_code)]
    pub(crate) fn write_transport(&self) -> &Arc<dyn WriteTransport> {
        &self.write_transport
    }

    /// Returns the disclosure domain targeted by this write session.
    #[must_use]
    pub const fn domain(&self) -> &Domain {
        &self.domain
    }

    /// Returns the WAL writer identity assigned to this write session.
    #[must_use]
    pub const fn writer_id(&self) -> &WriterId {
        &self.writer_id
    }

    /// Streams bytes from `reader` through the canonical FastCDC chunker into
    /// deduplicated `TRNPACK` delta packs with bounded `O(1 chunk)` memory.
    ///
    /// Returns a [`BlobReceipt`] carrying the opaque [`BlobId`] and total
    /// logical byte count.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] on stream read, manifest encoding, deduplication, or
    /// delta-pack upload failure.
    pub async fn put_stream<R>(&mut self, reader: R) -> Result<BlobReceipt>
    where
        R: AsyncRead + Unpin + Send,
    {
        match &mut self.backend {
            WriteSessionBackend::Direct { writer } => {
                let (content_ref, size_bytes) =
                    writer.write_content_stream(reader).await.map_err(|err| {
                        Error::from_store_error(
                            "put_stream",
                            Some(format!("{}/wal/{}", self.domain, self.writer_id)),
                            err,
                        )
                    })?;
                Ok(BlobReceipt {
                    blob_id: BlobId::from_core(content_ref),
                    size_bytes,
                })
            }
            #[cfg(feature = "gateway")]
            WriteSessionBackend::Gateway { .. } => self.put_stream_gateway(reader).await,
        }
    }

    /// Convenience wrapper over [`Self::put_stream`] for an in-memory byte slice.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] on chunking, deduplication, or pack upload failure.
    pub async fn put_bytes(&mut self, bytes: &[u8]) -> Result<BlobReceipt> {
        self.put_stream(std::io::Cursor::new(bytes)).await
    }

    /// Buffers and deduplicates one individual Terrane object `(kind, payload)`
    /// into the appropriate `Data` or `Metadata` delta-pack lane.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] on deduplication, compression, or pack upload failure.
    pub async fn put_object(&mut self, kind: ObjectKind, payload: &[u8]) -> Result<ObjectDigest> {
        match &mut self.backend {
            WriteSessionBackend::Direct { writer } => {
                let id = writer
                    .add_object(kind.to_core(), payload)
                    .await
                    .map_err(|err| {
                        Error::from_store_error(
                            "put_object",
                            Some(format!("{}/wal/{}", self.domain, self.writer_id)),
                            err,
                        )
                    })?;
                Ok(ObjectDigest::from_core(id))
            }
            #[cfg(feature = "gateway")]
            WriteSessionBackend::Gateway { .. } => {
                let id = self.add_object_gateway(kind.to_core(), payload).await?;
                Ok(ObjectDigest::from_core(id))
            }
        }
    }

    /// Seals and uploads all remaining buffered `Data` and `Metadata` delta
    /// packs and returns a [`SealedDelta`] ready for
    /// [`crate::TerraneClient::publish_wal`].
    ///
    /// # Errors
    ///
    /// Returns [`Error`] if sealing or uploading any remaining pack fails.
    pub async fn finish(mut self) -> Result<SealedDelta> {
        let packs = match self.backend {
            WriteSessionBackend::Direct { writer } => {
                let uploaded = writer.finish().await.map_err(|err| {
                    Error::from_store_error(
                        "finish_write",
                        Some(format!("{}/wal/{}", self.domain, self.writer_id)),
                        err,
                    )
                })?;
                uploaded
                    .into_iter()
                    .map(|p| UploadedPackRef {
                        pack_id: PackId::from_core(p.pack_id),
                        nonce: p.nonce,
                        pack_bytes: p.pack_bytes,
                    })
                    .collect()
            }
            #[cfg(feature = "gateway")]
            WriteSessionBackend::Gateway { .. } => {
                self.flush_gateway_lane(PackFlag::Data).await?;
                self.flush_gateway_lane(PackFlag::Metadata).await?;
                match self.backend {
                    WriteSessionBackend::Gateway { uploaded, .. } => uploaded,
                    WriteSessionBackend::Direct { .. } => Vec::new(),
                }
            }
        };

        Ok(SealedDelta {
            domain: self.domain,
            writer_id: self.writer_id,
            packs,
        })
    }

    #[cfg(feature = "gateway")]
    async fn put_stream_gateway<R>(&mut self, mut reader: R) -> Result<BlobReceipt>
    where
        R: AsyncRead + Unpin + Send,
    {
        let profile = ChunkerProfile::production_ref();
        let mut chunker = StreamingChunker::new(profile);
        let mut scratch = vec![0u8; GATEWAY_STREAM_READ_BUF];
        let mut entries: Vec<(Digest, u64)> = Vec::new();
        let mut total_size = 0u64;

        loop {
            let n = reader
                .read(&mut scratch)
                .await
                .map_err(|err| Error::from_io("put_stream", Some(self.domain.to_string()), err))?;
            if n == 0 {
                break;
            }
            let mut ready = Vec::new();
            chunker.push(&scratch[..n], |chunk| ready.push(chunk));
            for chunk in ready {
                let len = chunk.len() as u64;
                total_size = total_size.checked_add(len).ok_or_else(|| {
                    Error::new(ErrorKind::TooLarge, "content stream size overflowed u64")
                        .with_operation("put_stream")
                })?;
                let id = self.add_object_gateway(Kind::Chunk, &chunk).await?;
                entries.push((id, len));
            }
        }

        let mut trailing = Vec::new();
        chunker.finish(|chunk| trailing.push(chunk));
        for chunk in trailing {
            let len = chunk.len() as u64;
            total_size = total_size.checked_add(len).ok_or_else(|| {
                Error::new(ErrorKind::TooLarge, "content stream size overflowed u64")
                    .with_operation("put_stream")
            })?;
            let id = self.add_object_gateway(Kind::Chunk, &chunk).await?;
            entries.push((id, len));
        }

        let min_u64 = profile.min() as u64;
        if entries.len() == 1 && total_size <= min_u64 {
            let (id, _) = entries.pop().ok_or_else(|| {
                Error::new(ErrorKind::Internal, "missing inline chunk entry")
                    .with_operation("put_stream")
            })?;
            return Ok(BlobReceipt {
                blob_id: BlobId::from_core(ContentRef::Inline(id)),
                size_bytes: total_size,
            });
        }

        let manifest = Manifest {
            size: total_size,
            chunks: entries,
        };
        let manifest_bytes = CborManifestCodec.encode(&manifest).map_err(|err| {
            Error::new(ErrorKind::Internal, format!("encode blob manifest: {err}"))
                .with_operation("put_stream")
        })?;
        let manifest_id = self
            .add_object_gateway(Kind::Manifest, &manifest_bytes)
            .await?;

        Ok(BlobReceipt {
            blob_id: BlobId::from_core(ContentRef::Chunked(manifest_id)),
            size_bytes: total_size,
        })
    }

    #[cfg(feature = "gateway")]
    async fn add_object_gateway(&mut self, kind: Kind, raw_payload: &[u8]) -> Result<Digest> {
        let id = object_id(kind, raw_payload);
        let should_flush = match &mut self.backend {
            WriteSessionBackend::Gateway {
                seal_at,
                seen,
                data_bodies,
                data_bytes,
                meta_bodies,
                meta_bytes,
                codec,
                ..
            } => {
                if !seen.insert((kind, id)) {
                    return Ok(id);
                }

                let (frame_codec, stored) = match codec.compress(raw_payload) {
                    Ok(compressed) if compressed.len() < raw_payload.len() => {
                        (PackCodec::Zstd, compressed)
                    }
                    _ => (PackCodec::Raw, raw_payload.to_vec()),
                };
                let approx_frame = 38usize.saturating_add(stored.len());
                let body = PackBody {
                    kind,
                    id,
                    codec: frame_codec,
                    stored,
                };

                match PackFlag::of_kind(kind) {
                    PackFlag::Data => {
                        data_bodies.push(body);
                        *data_bytes = data_bytes.saturating_add(approx_frame);
                        (*data_bytes >= *seal_at).then_some(PackFlag::Data)
                    }
                    PackFlag::Metadata => {
                        meta_bodies.push(body);
                        *meta_bytes = meta_bytes.saturating_add(approx_frame);
                        (*meta_bytes >= *seal_at).then_some(PackFlag::Metadata)
                    }
                }
            }
            WriteSessionBackend::Direct { .. } => None,
        };

        if let Some(lane) = should_flush {
            self.flush_gateway_lane(lane).await?;
        }
        Ok(id)
    }

    #[cfg(feature = "gateway")]
    async fn flush_gateway_lane(&mut self, lane: PackFlag) -> Result<()> {
        let (transport, mut bodies) = match &mut self.backend {
            WriteSessionBackend::Gateway {
                transport,
                data_bodies,
                data_bytes,
                meta_bodies,
                meta_bytes,
                ..
            } => {
                let bodies = match lane {
                    PackFlag::Data => {
                        *data_bytes = 0;
                        std::mem::take(data_bodies)
                    }
                    PackFlag::Metadata => {
                        *meta_bytes = 0;
                        std::mem::take(meta_bodies)
                    }
                };
                (std::sync::Arc::clone(transport), bodies)
            }
            WriteSessionBackend::Direct { .. } => return Ok(()),
        };

        if bodies.is_empty() {
            return Ok(());
        }

        // Batch deduplicate against the gateway before sealing and uploading.
        let ids: Vec<Digest> = bodies.iter().map(|b| b.id).collect();
        let present = transport.has_batch_raw(&self.domain, &ids).await?;
        if present.len() != bodies.len() {
            return Err(Error::new(
                ErrorKind::IntegrityViolation,
                format!(
                    "gateway `has` returned {} bits for {} requested objects",
                    present.len(),
                    bodies.len()
                ),
            )
            .with_operation("upload_wal_pack"));
        }
        bodies = bodies
            .into_iter()
            .zip(present)
            .filter_map(|(body, exists)| (!exists).then_some(body))
            .collect();
        if bodies.is_empty() {
            return Ok(());
        }

        let pack_bytes = close_pack(bodies).ok_or_else(|| {
            Error::new(ErrorKind::Internal, "failed to seal TRNPACK delta pack")
                .with_operation("upload_wal_pack")
        })?;
        let uploaded_ref = transport
            .upload_wal_pack(&self.domain, &self.writer_id, pack_bytes)
            .await?;

        if let WriteSessionBackend::Gateway { uploaded, .. } = &mut self.backend {
            uploaded.push(uploaded_ref);
        }
        Ok(())
    }
}

impl fmt::Debug for WriteSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WriteSession")
            .field("domain", &self.domain)
            .field("writer_id", &self.writer_id)
            .finish()
    }
}
