//! Local NVMe WAL write-absorption buffer and async micro-batch flusher.
//!
//! Absorbs high-QPS Nix and REAPI catalog writes locally on NVMe into a
//! crash-safe CBOR spool file and flushes signed
//! [`terrane_catalog::wal::SignedSegment`] micro-batches asynchronously to
//! `<domain>/wal/<writer>/<20-digit-seq>.wal` in the backing [`ObjectStore`].

use std::fs::{self, File, OpenOptions};
use std::io::Write as _;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Bytes;
use terrane_authz::Token;
use terrane_catalog::wal::{
    CATALOG_ID_BYTES, GENESIS_HASH, MicroBatch, PullBudget, WalEntry, WalKey, valid_writer_name,
};
use terrane_cbor::encode as cbor_encode;
use terrane_core::base::Digest;
use terrane_format::domain::Domain;
use terrane_format::keys::NONCE_BYTES;
use terrane_store::backend::ObjectStore;
use terrane_store::model::CreateOutcome;
use tokio::sync::{Notify, watch};

/// Configuration for [`WalSidecarBuffer`].
#[derive(Debug, Clone)]
pub struct WalSidecarConfig {
    /// 16-byte catalog / store identity (`STORE.id`).
    pub catalog_id: [u8; CATALOG_ID_BYTES],
    /// Target disclosure domain (`public` or `private/<name>`).
    pub domain: Domain,
    /// Stable writer identifier (used as `<domain>/wal/<writer_id>/...`).
    pub writer_id: Vec<u8>,
    /// Authorizing writer capability token embedded in segment headers.
    pub token: Token,
    /// Ed25519 signing seed corresponding to `token.holder()`.
    pub secret_seed: [u8; 32],
    /// Local NVMe directory where pending entries are durably spooled before flush.
    pub spool_dir: PathBuf,
    /// Maximum time between asynchronous micro-batch flushes.
    pub flush_interval: Duration,
    /// Maximum number of entries buffered in one micro-batch before forcing flush.
    pub max_batch_entries: usize,
    /// Maximum approximate buffered byte weight before forcing flush.
    pub max_batch_bytes: usize,
}

#[derive(Debug)]
struct SidecarInner {
    next_seq: u64,
    prev_wal_hash: Digest,
    base_l1_epoch: u64,
    pending: MicroBatch,
    flushed_segments: u64,
}

/// Asynchronous WAL write-absorption buffer backing local sidecar writes.
#[derive(Clone)]
pub struct WalSidecarBuffer {
    config: WalSidecarConfig,
    inner: Arc<Mutex<SidecarInner>>,
    notify: Arc<Notify>,
}

impl WalSidecarBuffer {
    /// Opens (or creates) `config.spool_dir` and initializes an empty
    /// [`WalSidecarBuffer`] starting at 1-indexed sequence `initial_seq`
    /// (`>= 1`, using [`GENESIS_HASH`] when `initial_seq == 1`).
    ///
    /// # Errors
    ///
    /// Returns an error string if `config.spool_dir` cannot be created,
    /// `config.writer_id` fails [`valid_writer_name`], or `initial_seq == 0`.
    pub fn open(
        config: WalSidecarConfig,
        initial_seq: u64,
        prev_wal_hash: Digest,
        base_l1_epoch: u64,
    ) -> Result<Self, String> {
        if initial_seq == 0 {
            return Err("WAL segment sequence numbers are 1-indexed (must be >= 1)".to_owned());
        }
        if !valid_writer_name(&config.writer_id) {
            return Err(format!(
                "invalid WAL writer_id: {:?}",
                String::from_utf8_lossy(&config.writer_id)
            ));
        }
        fs::create_dir_all(&config.spool_dir).map_err(|err| {
            format!(
                "create WAL spool directory {}: {err}",
                config.spool_dir.display()
            )
        })?;
        let max_entries = config.max_batch_entries.max(1);
        let max_bytes = config.max_batch_bytes.max(1024);
        Ok(Self {
            config,
            inner: Arc::new(Mutex::new(SidecarInner {
                next_seq: initial_seq,
                prev_wal_hash,
                base_l1_epoch,
                pending: MicroBatch::new(max_entries, max_bytes),
                flushed_segments: 0,
            })),
            notify: Arc::new(Notify::new()),
        })
    }

    /// Durably appends `entry` into the local NVMe CBOR spool and stages it
    /// in the active [`MicroBatch`] for asynchronous WAL segment flush.
    ///
    /// # Errors
    ///
    /// Returns an error string if encoding or fsyncing the local spool fails
    /// or the internal mutex is poisoned.
    pub fn enqueue(
        &self,
        entry: WalEntry,
        delta_packs: &[(Digest, [u8; NONCE_BYTES])],
    ) -> Result<usize, String> {
        let encoded = cbor_encode(&entry.to_cbor())
            .map_err(|err| format!("encode spooled WAL entry as CBOR: {err}"))?;
        let frame_len = u32::try_from(encoded.len())
            .map_err(|_| "spooled WAL entry exceeds u32 frame size".to_owned())?;

        let spool_path = self.config.spool_dir.join("pending.cborseq");
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&spool_path)
            .map_err(|err| format!("open WAL spool {}: {err}", spool_path.display()))?;
        file.write_all(&frame_len.to_be_bytes())
            .and_then(|()| file.write_all(&encoded))
            .and_then(|()| file.sync_data())
            .map_err(|err| format!("write/sync WAL spool {}: {err}", spool_path.display()))?;

        let (pending_len, should_wake) = {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| "WAL sidecar lock poisoned".to_owned())?;
            guard.pending.stage_entry(entry, delta_packs);
            (guard.pending.entries.len(), guard.pending.should_flush())
        };

        if should_wake {
            self.notify.notify_one();
        }
        Ok(pending_len)
    }

    /// Returns the number of entries currently buffered awaiting flush.
    #[must_use]
    pub fn pending_len(&self) -> usize {
        self.inner
            .lock()
            .map(|g| g.pending.entries.len())
            .unwrap_or(0)
    }

    /// Returns the number of WAL segments flushed to the object store so far.
    #[must_use]
    pub fn flushed_segments(&self) -> u64 {
        self.inner.lock().map(|g| g.flushed_segments).unwrap_or(0)
    }

    /// Flushes all currently buffered entries into one signed WAL segment in
    /// `store` under `<domain>/wal/<writer_id>/<20-digit-seq>.wal`.
    ///
    /// Returns `Ok(None)` when the buffer is empty.
    ///
    /// # Errors
    ///
    /// Returns an error string if signing, budget checks, encoding, or
    /// `store.create` fails.
    pub async fn flush_once<S>(&self, store: &S) -> Result<Option<(String, Digest)>, String>
    where
        S: ObjectStore + ?Sized,
    {
        let (batch, seq, prev_wal_hash, base_l1_epoch) = {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| "WAL sidecar lock poisoned".to_owned())?;
            if guard.pending.entries.is_empty() {
                return Ok(None);
            }
            let max_entries = guard.pending.max_entries;
            let max_bytes = guard.pending.max_bytes;
            let batch =
                std::mem::replace(&mut guard.pending, MicroBatch::new(max_entries, max_bytes));
            (
                batch,
                guard.next_seq,
                guard.prev_wal_hash,
                guard.base_l1_epoch,
            )
        };

        let budget = PullBudget::default();
        let segment = match batch.flush_segment_checked(
            &budget,
            self.config.catalog_id,
            self.config.domain.clone(),
            self.config.writer_id.clone(),
            seq,
            prev_wal_hash,
            base_l1_epoch,
            self.config.token.clone(),
            &self.config.secret_seed,
            Vec::new(),
        ) {
            Ok(seg) => seg,
            Err(err) => {
                self.requeue_batch(batch);
                return Err(format!("build signed WAL segment seq={seq}: {err}"));
            }
        };

        let wal_hash = segment
            .segment_hash()
            .map_err(|err| format!("compute WAL segment hash seq={seq}: {err}"))?;
        let encoded = segment
            .encode()
            .map_err(|err| format!("encode WAL segment seq={seq}: {err}"))?;
        let key = WalKey::Segment {
            domain: self.config.domain.clone(),
            writer: self.config.writer_id.clone(),
            seq,
        }
        .render()
        .map_err(|err| format!("render WAL key seq={seq}: {err}"))?;

        match store.create(&key, Bytes::from(encoded)).await {
            Ok(CreateOutcome::Created { .. }) => {
                {
                    let mut guard = self
                        .inner
                        .lock()
                        .map_err(|_| "WAL sidecar lock poisoned".to_owned())?;
                    guard.next_seq = seq.saturating_add(1);
                    guard.prev_wal_hash = wal_hash;
                    guard.flushed_segments = guard.flushed_segments.saturating_add(1);
                }
                let spool_path = self.config.spool_dir.join("pending.cborseq");
                if let Ok(file) = File::create(&spool_path) {
                    let _ = file.sync_data();
                }
                Ok(Some((key, wal_hash)))
            }
            Ok(CreateOutcome::Taken) => {
                self.requeue_batch(batch);
                Err(format!("WAL segment key already exists: {key}"))
            }
            Err(err) => {
                self.requeue_batch(batch);
                Err(format!("persist WAL segment {key}: {err}"))
            }
        }
    }

    fn requeue_batch(&self, batch: MicroBatch) {
        if let Ok(mut guard) = self.inner.lock() {
            let mut restored = batch.entries;
            restored.append(&mut guard.pending.entries);
            guard.pending.entries = restored;
            let mut packs = batch.delta_packs;
            packs.append(&mut guard.pending.delta_packs);
            guard.pending.delta_packs = packs;
        }
    }

    /// Runs the background micro-batch flush loop until `shutdown` fires,
    /// performing one final drain flush before returning.
    pub async fn run_flush_loop<S>(self, store: Arc<S>, mut shutdown: watch::Receiver<bool>)
    where
        S: ObjectStore + ?Sized,
    {
        let mut ticker =
            tokio::time::interval(self.config.flush_interval.max(Duration::from_millis(50)));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                _ = shutdown.changed() => break,
                () = self.notify.notified() => {
                    if let Err(err) = self.flush_once(store.as_ref()).await {
                        tracing::warn!("WAL sidecar flush failed: {err}");
                    }
                }
                _ = ticker.tick() => {
                    if self.pending_len() > 0
                        && let Err(err) = self.flush_once(store.as_ref()).await
                    {
                        tracing::warn!("WAL sidecar periodic flush failed: {err}");
                    }
                }
            }
        }
        if self.pending_len() > 0 {
            let _ = self.flush_once(store.as_ref()).await;
        }
    }
}

/// Re-exports [`GENESIS_HASH`] for callers initializing a fresh writer stream.
pub const INITIAL_PREV_WAL_HASH: Digest = GENESIS_HASH;

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use terrane_authz::{Grant, Pattern, RootBlock, Verb, issue_token_ed25519};
    use terrane_catalog::wal::{EntryKind, SignedSegment, wal_ref_path};
    use terrane_store::memory::MemoryBucket;

    fn mint_writer_token(
        issuer_key: &SigningKey,
        holder_key: &SigningKey,
        domain: Domain,
        writer: &[u8],
    ) -> Token {
        let root = RootBlock {
            subject: b"node-1".to_vec(),
            grants: vec![Grant {
                domain,
                pattern: Pattern::exact(wal_ref_path(writer)),
                verbs: vec![Verb::Commit],
            }],
            expiry: 2_000_000_000,
            holder: holder_key.verifying_key().to_bytes().to_vec(),
        };
        issue_token_ed25519(issuer_key, root).unwrap_or_else(|e| panic!("issue writer token: {e}"))
    }

    #[tokio::test]
    async fn wal_sidecar_absorbs_locally_and_flushes_signed_segment() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let issuer_key = SigningKey::from_bytes(&[3u8; 32]);
        let holder_key = SigningKey::from_bytes(&[7u8; 32]);
        let token = mint_writer_token(&issuer_key, &holder_key, Domain::Public, b"node-1");

        let buffer = WalSidecarBuffer::open(
            WalSidecarConfig {
                catalog_id: [0xAB; CATALOG_ID_BYTES],
                domain: Domain::Public,
                writer_id: b"node-1".to_vec(),
                token,
                secret_seed: holder_key.to_bytes(),
                spool_dir: dir.path().join("wal-spool"),
                flush_interval: Duration::from_millis(50),
                max_batch_entries: 4,
                max_batch_bytes: 64 * 1024,
            },
            1,
            INITIAL_PREV_WAL_HASH,
            0,
        )
        .unwrap_or_else(|e| panic!("open: {e}"));

        let entry = WalEntry {
            ns: b"reapi-ac".to_vec(),
            key: b"sha256/aaaa/00000000000000000042".to_vec(),
            content_id: Digest::new([0x22; 32]),
            metadata: b"action-result".to_vec(),
            attested_at: 1_700_000_000,
            kind: EntryKind::Live,
        };
        assert_eq!(
            buffer
                .enqueue(entry, &[])
                .unwrap_or_else(|e| panic!("enqueue: {e}")),
            1
        );
        assert_eq!(buffer.pending_len(), 1);

        let store = MemoryBucket::new();
        let flushed = buffer
            .flush_once(&store)
            .await
            .unwrap_or_else(|e| panic!("flush: {e}"))
            .unwrap_or_else(|| panic!("expected flushed segment"));

        assert_eq!(flushed.0, "public/wal/node-1/00000000000000000001.wal");
        assert_eq!(buffer.pending_len(), 0);
        assert_eq!(buffer.flushed_segments(), 1);

        let stored = store
            .get(&flushed.0)
            .await
            .unwrap_or_else(|e| panic!("get: {e}"))
            .unwrap_or_else(|| panic!("segment present"));
        let decoded = SignedSegment::decode(&stored.value, &PullBudget::default())
            .unwrap_or_else(|e| panic!("decode segment: {e}"));
        assert!(
            decoded
                .verify_signature()
                .unwrap_or_else(|e| panic!("verify sig: {e}"))
        );
        assert_eq!(decoded.entries.len(), 1);
    }
}
