//! Testable protocol contract around the Cloudflare R2 bucket binding.
//!
//! JavaScript reflection stays in the wasm production adapter. Ordering,
//! bounds, metadata-before-body reads, resumable multipart identity, and
//! ambiguous abort handling live here so native tests can exercise them.

use anyhow::{Context as _, Result, bail};
use async_trait::async_trait;

use aos_hub_model::delivery_http::strong_if_match_etag;
use aos_hub_model::storage::MultipartAbortOutcome;
use aos_hub_model::storage::PartTag;
use aos_hub_model::storage::WORKER_MAX_SURFACE_LIST_CURSOR_BYTES;
use aos_hub_service::surface_write::SurfaceDeleteOutcome;
use aos_hub_service::surface_write::SurfaceDeletePrecondition;

/// Cloudflare's maximum number of parts in one R2 multipart completion.
pub const MAX_R2_MULTIPART_PARTS: usize = 10_000;

/// R2 custom metadata key stamping the guard's monotonic attempt number on
/// guarded writes (`EFF-3`).
pub const GUARD_ATTEMPT_METADATA_KEY: &str = "x-aos-guard-attempt";

/// One raw R2 listing response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct R2ListPage {
    /// Objects observed by the listing request.
    pub objects: Vec<R2ListObject>,
    /// Opaque next cursor.
    pub cursor: Option<String>,
}

/// One object and its provider identity from an R2 listing response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct R2ListObject {
    /// Full bucket key.
    pub key: String,
    /// Provider-observed object size.
    pub size: u64,
    /// Provider-issued strong entity tag.
    pub etag: String,
    /// Opaque identity of this particular upload at the key.
    pub version: String,
}

/// Provider identity returned by one body-free R2 metadata lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct R2HeadObject {
    /// Provider-observed object size.
    pub size: u64,
    /// Provider-issued strong entity tag.
    pub etag: String,
    /// Opaque identity of this particular upload at the key.
    pub version: String,
    /// Monotonic guard attempt stamp from `x-aos-guard-attempt` custom metadata,
    /// when written under `HybridObjectGuard`.
    pub guard_attempt: Option<u64>,
    /// Monotonic guard incarnation observed alongside this HEAD (`EFF-6`).
    pub guard_incarnation: Option<u64>,
}

/// Narrow raw operations implemented by the real `worker::Bucket` adapter.
#[async_trait(?Send)]
pub trait R2BucketAdapter {
    /// Atomically writes one object.
    async fn put(&self, key: &str, bytes: &[u8]) -> Result<()>;
    /// Atomically writes one object only when the R2 precondition holds (`PUB-P6`).
    async fn put_conditional(
        &self,
        key: &str,
        bytes: &[u8],
        precondition: &aos_hub_service::surface_write::ConditionalWritePrecondition,
    ) -> Result<aos_hub_service::surface_write::ConditionalWriteOutcome> {
        let _ = (key, bytes, precondition);
        anyhow::bail!("conditional R2 PUT is not supported by this adapter")
    }
    /// Atomically writes one object with custom provider metadata.
    async fn put_with_metadata(
        &self,
        key: &str,
        bytes: &[u8],
        _custom_metadata: &[(&str, &str)],
    ) -> Result<()> {
        self.put(key, bytes).await
    }
    /// Idempotently deletes one object.
    async fn delete(&self, key: &str) -> Result<()>;
    /// Lists one backend page.
    async fn list(&self, prefix: &str, cursor: Option<&str>, limit: usize) -> Result<R2ListPage>;
    /// Reads object identity metadata without requesting its body.
    async fn head(&self, key: &str) -> Result<Option<R2HeadObject>>;
    /// Reads a complete small object body.
    async fn read(&self, key: &str) -> Result<Option<Vec<u8>>>;
    /// Creates an upload and returns its opaque id.
    async fn create_multipart(&self, key: &str) -> Result<String>;
    /// Creates a multipart upload whose completed object carries custom metadata.
    async fn create_multipart_with_metadata(
        &self,
        key: &str,
        _custom_metadata: &[(&str, &str)],
    ) -> Result<String> {
        self.create_multipart(key).await
    }
    /// Uploads one part against a resumable `(key, upload_id)` identity.
    async fn upload_part(
        &self,
        key: &str,
        upload_id: &str,
        part_number: u32,
        bytes: &[u8],
    ) -> Result<String>;
    /// Completes a resumable upload with already sorted parts.
    async fn complete_multipart(
        &self,
        key: &str,
        upload_id: &str,
        parts: &[PartTag],
    ) -> Result<String>;
    /// Attempts to abort a resumable upload.
    async fn abort_multipart(&self, key: &str, upload_id: &str) -> Result<()>;
}

/// Backend-independent enforcement around one R2 adapter.
pub struct R2Contract<A> {
    adapter: A,
}

impl<A> R2Contract<A>
where
    A: R2BucketAdapter,
{
    /// Wraps a raw R2 adapter.
    pub const fn new(adapter: A) -> Self {
        Self { adapter }
    }

    /// Atomically writes one object.
    ///
    /// # Errors
    ///
    /// Returns an error if the underlying R2 bucket write fails.
    pub async fn put(&self, key: &str, bytes: &[u8]) -> Result<()> {
        self.adapter.put(key, bytes).await
    }

    /// Atomically writes one object only when `precondition` holds (`PUB-P6`).
    ///
    /// # Errors
    ///
    /// Returns an error if the underlying R2 bucket does not support
    /// conditional writes or the write fails.
    pub async fn put_conditional(
        &self,
        key: &str,
        bytes: &[u8],
        precondition: &aos_hub_service::surface_write::ConditionalWritePrecondition,
    ) -> Result<aos_hub_service::surface_write::ConditionalWriteOutcome> {
        self.adapter.put_conditional(key, bytes, precondition).await
    }

    /// Atomically writes one object stamped with the guard's monotonic
    /// `x-aos-guard-attempt` custom metadata.
    ///
    /// # Errors
    ///
    /// Returns an error if `attempt == 0` or the underlying R2 bucket write fails.
    pub async fn put_with_attempt(&self, key: &str, bytes: &[u8], attempt: u64) -> Result<()> {
        anyhow::ensure!(attempt > 0, "guard attempt stamp must be positive");
        let stamp = attempt.to_string();
        self.adapter
            .put_with_metadata(key, bytes, &[(GUARD_ATTEMPT_METADATA_KEY, stamp.as_str())])
            .await
    }

    /// Idempotently deletes one object.
    ///
    /// # Errors
    ///
    /// Returns an error if the underlying R2 bucket delete fails.
    pub async fn delete(&self, key: &str) -> Result<()> {
        self.adapter.delete(key).await
    }

    /// Reads and validates object identity metadata without requesting its body.
    ///
    /// # Errors
    ///
    /// Returns an error if the R2 head call fails or returns an invalid upload
    /// version or weak/malformed ETag.
    pub async fn head(&self, key: &str) -> Result<Option<R2HeadObject>> {
        let Some(object) = self.adapter.head(key).await? else {
            return Ok(None);
        };
        anyhow::ensure!(
            aos_hub_db::storage_work::valid_provider_version(&object.version),
            "R2 head {key} returned an invalid upload version"
        );
        let etag = strong_if_match_etag(&object.etag)
            .with_context(|| format!("R2 head {key} returned an invalid strong ETag"))?;
        Ok(Some(R2HeadObject { etag, ..object }))
    }

    /// Deletes one object only while its provider identity still matches the
    /// reviewed inventory.
    ///
    /// The Workers R2 binding has no conditional `delete`, so this is a fenced
    /// head-then-delete rather than one atomic provider operation. It is sound
    /// only for the deployment bucket, which the Hub alone writes: keys are
    /// content-addressed, the catalog row is already tombstoned, and pushes
    /// refuse to re-adopt a digest whose blob row is not active while the GC
    /// registry lock is held. Nothing can therefore replace the key with new
    /// content between the identity check and the delete, so the acknowledged
    /// ETag is the one that was observed.
    ///
    /// # Errors
    ///
    /// Returns an error without a strong expected ETag, for an invalid provider
    /// ETag, or when the binding fails.
    pub async fn delete_if_matches(
        &self,
        key: &str,
        expected: &SurfaceDeletePrecondition,
    ) -> Result<SurfaceDeleteOutcome> {
        let supplied_etag = expected
            .etag
            .as_deref()
            .filter(|etag| !etag.is_empty())
            .context("R2 identity-checked deletion requires a strong ETag")?;
        let expected_etag = strong_if_match_etag(supplied_etag)?;
        let expected_version = expected
            .expected_provider_version
            .as_deref()
            .filter(|version| !version.is_empty())
            .context("R2 identity-checked deletion requires an upload version")?;
        anyhow::ensure!(
            aos_hub_db::storage_work::valid_provider_version(expected_version),
            "R2 identity-checked deletion received an invalid upload version"
        );

        let Some(current) = self.head(key).await? else {
            return Ok(SurfaceDeleteOutcome::NotFound);
        };
        let current_etag = strong_if_match_etag(&current.etag)?;
        let size_matches = expected
            .size
            .is_none_or(|size| u64::try_from(size).ok() == Some(current.size));
        let version_matches = current.version == expected_version;
        if current_etag != expected_etag || !size_matches || !version_matches {
            return Ok(SurfaceDeleteOutcome::PreconditionFailed {
                detail: "backend object identity changed after inventory".to_string(),
            });
        }

        self.adapter.delete(key).await?;
        // Acknowledge the identity exactly as the caller supplied it. The R2
        // read path reports the bare `etag` property while the If-Match form
        // is quoted, and callers compare the acknowledgement verbatim.
        Ok(SurfaceDeleteOutcome::ConditionalDeleteAcknowledged {
            etag: supplied_etag.to_string(),
        })
    }

    /// Lists and validates one raw R2 page.
    ///
    /// # Errors
    ///
    /// Returns an error if `limit == 0`, `cursor` exceeds the cursor byte
    /// bound, the underlying R2 listing fails, or the returned page violates
    /// size, key, version, ETag, or forward-progress invariants.
    pub async fn list(
        &self,
        prefix: &str,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<R2ListPage> {
        if limit == 0
            || cursor.is_some_and(|value| value.len() > WORKER_MAX_SURFACE_LIST_CURSOR_BYTES)
        {
            bail!("invalid R2 listing request");
        }
        let mut page = self.adapter.list(prefix, cursor, limit).await?;
        if page.objects.len() > limit
            || page.objects.iter().any(|object| {
                object.key.is_empty()
                    || !aos_hub_db::storage_work::valid_provider_version(&object.version)
                    || aos_hub_model::delivery_http::strong_if_match_etag(&object.etag).is_err()
            })
            || page.cursor.as_ref().is_some_and(|value| {
                value.is_empty() || value.len() > WORKER_MAX_SURFACE_LIST_CURSOR_BYTES
            })
            || (page.cursor.is_some() && page.cursor.as_deref() == cursor)
        {
            bail!("invalid R2 listing response");
        }
        for object in &mut page.objects {
            object.etag = aos_hub_model::delivery_http::strong_if_match_etag(&object.etag)?;
        }
        Ok(page)
    }

    /// Reads a small body only after its metadata passes the semantic cap.
    ///
    /// # Errors
    ///
    /// Returns an error if the metadata lookup or body read fails, the object
    /// exceeds `maximum` or `usize::MAX`, or the object disappears or changes
    /// length between `head` and `read`.
    pub async fn read_bounded(&self, key: &str, maximum: usize) -> Result<Option<Vec<u8>>> {
        let Some(object) = self.head(key).await? else {
            return Ok(None);
        };
        let size = usize::try_from(object.size).context("R2 object size exceeds usize")?;
        if size > maximum {
            bail!("R2 object exceeds the semantic body cap");
        }
        let body = self
            .adapter
            .read(key)
            .await?
            .context("R2 object disappeared after HEAD")?;
        if body.len() != size || body.len() > maximum {
            bail!("R2 object changed after HEAD");
        }
        Ok(Some(body))
    }

    /// Creates one multipart upload.
    ///
    /// # Errors
    ///
    /// Returns an error if the underlying R2 multipart creation fails.
    pub async fn create_multipart(&self, key: &str) -> Result<String> {
        self.adapter.create_multipart(key).await
    }

    /// Creates one multipart upload stamped with the guard's monotonic
    /// `x-aos-guard-attempt` custom metadata.
    ///
    /// # Errors
    ///
    /// Returns an error if `attempt == 0` or the underlying R2 multipart
    /// creation fails.
    pub async fn create_multipart_with_attempt(&self, key: &str, attempt: u64) -> Result<String> {
        anyhow::ensure!(attempt > 0, "guard attempt stamp must be positive");
        let stamp = attempt.to_string();
        self.adapter
            .create_multipart_with_metadata(key, &[(GUARD_ATTEMPT_METADATA_KEY, stamp.as_str())])
            .await
    }

    /// Resumes an upload by exact key/id and writes one valid part.
    ///
    /// # Errors
    ///
    /// Returns an error if `upload_id` is empty, `part_number == 0`, `bytes` is
    /// empty, the underlying part upload fails, or R2 returns an empty ETag.
    pub async fn upload_part(
        &self,
        key: &str,
        upload_id: &str,
        part_number: u32,
        bytes: &[u8],
    ) -> Result<PartTag> {
        if upload_id.is_empty() || part_number == 0 || bytes.is_empty() {
            bail!("invalid R2 multipart part");
        }
        let etag = self
            .adapter
            .upload_part(key, upload_id, part_number, bytes)
            .await?;
        if etag.is_empty() {
            bail!("R2 multipart part returned an empty ETag");
        }
        Ok(PartTag { part_number, etag })
    }

    /// Sorts and validates a complete part manifest before calling R2.
    ///
    /// # Errors
    ///
    /// Returns an error if `upload_id` is empty, `parts` is empty or exceeds
    /// [`MAX_R2_MULTIPART_PARTS`], any part has number `0`, an empty ETag, or a
    /// duplicate part number, or completing the upload in R2 fails.
    pub async fn complete_multipart(
        &self,
        key: &str,
        upload_id: &str,
        parts: &[PartTag],
    ) -> Result<String> {
        if upload_id.is_empty() || parts.is_empty() || parts.len() > MAX_R2_MULTIPART_PARTS {
            bail!("invalid R2 multipart completion");
        }
        let mut sorted = parts.to_vec();
        sorted.sort_by_key(|part| part.part_number);
        if sorted
            .iter()
            .any(|part| part.part_number == 0 || part.etag.is_empty())
            || sorted
                .windows(2)
                .any(|pair| pair[0].part_number == pair[1].part_number)
        {
            bail!("invalid R2 multipart completion manifest");
        }
        self.adapter
            .complete_multipart(key, upload_id, &sorted)
            .await
    }

    /// Maps any indistinguishable abort error to conservative ambiguity.
    ///
    /// # Errors
    ///
    /// Returns an error if `upload_id` is empty.
    pub async fn abort_multipart(
        &self,
        key: &str,
        upload_id: &str,
    ) -> Result<MultipartAbortOutcome> {
        if upload_id.is_empty() {
            bail!("invalid R2 multipart upload id");
        }
        Ok(match self.adapter.abort_multipart(key, upload_id).await {
            Ok(()) => MultipartAbortOutcome::Aborted,
            Err(_) => MultipartAbortOutcome::PossiblyCompleted,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};

    use super::*;

    struct RecordingR2 {
        calls: RefCell<Vec<String>>,
        size: Option<u64>,
        body: Option<Vec<u8>>,
        abort_fails: Cell<bool>,
    }

    #[async_trait(?Send)]
    impl R2BucketAdapter for RecordingR2 {
        async fn put(&self, key: &str, _bytes: &[u8]) -> Result<()> {
            self.calls.borrow_mut().push(format!("put:{key}"));
            Ok(())
        }
        async fn delete(&self, key: &str) -> Result<()> {
            self.calls.borrow_mut().push(format!("delete:{key}"));
            Ok(())
        }
        async fn list(
            &self,
            prefix: &str,
            cursor: Option<&str>,
            _limit: usize,
        ) -> Result<R2ListPage> {
            self.calls
                .borrow_mut()
                .push(format!("list:{prefix}:{cursor:?}"));
            Ok(R2ListPage {
                objects: vec![R2ListObject {
                    key: format!("{prefix}a"),
                    size: self.size.unwrap_or(0),
                    etag: "fixture-etag".into(),
                    version: "fixture-upload-version".into(),
                }],
                cursor: Some("next".into()),
            })
        }
        async fn put_with_metadata(
            &self,
            key: &str,
            _bytes: &[u8],
            custom_metadata: &[(&str, &str)],
        ) -> Result<()> {
            self.calls
                .borrow_mut()
                .push(format!("put:{key}:{custom_metadata:?}"));
            Ok(())
        }
        async fn head(&self, key: &str) -> Result<Option<R2HeadObject>> {
            self.calls.borrow_mut().push(format!("head:{key}"));
            Ok(self.size.map(|size| R2HeadObject {
                size,
                etag: "fixture-etag".into(),
                version: "fixture-upload-version".into(),
                guard_attempt: None,
                guard_incarnation: None,
            }))
        }
        async fn read(&self, key: &str) -> Result<Option<Vec<u8>>> {
            self.calls.borrow_mut().push(format!("read:{key}"));
            Ok(self.body.clone())
        }
        async fn create_multipart(&self, key: &str) -> Result<String> {
            self.calls.borrow_mut().push(format!("create:{key}"));
            Ok("upload-1".into())
        }
        async fn upload_part(
            &self,
            key: &str,
            upload_id: &str,
            part: u32,
            _bytes: &[u8],
        ) -> Result<String> {
            self.calls
                .borrow_mut()
                .push(format!("part:{key}:{upload_id}:{part}"));
            Ok(format!("etag-{part}"))
        }
        async fn complete_multipart(
            &self,
            key: &str,
            upload_id: &str,
            parts: &[PartTag],
        ) -> Result<String> {
            self.calls.borrow_mut().push(format!(
                "complete:{key}:{upload_id}:{:?}",
                parts
                    .iter()
                    .map(|part| part.part_number)
                    .collect::<Vec<_>>()
            ));
            Ok("\"complete-etag\"".into())
        }
        async fn abort_multipart(&self, key: &str, upload_id: &str) -> Result<()> {
            self.calls
                .borrow_mut()
                .push(format!("abort:{key}:{upload_id}"));
            if self.abort_fails.get() {
                bail!("ambiguous abort")
            }
            Ok(())
        }
    }

    fn fake(size: u64, body: Vec<u8>) -> R2Contract<RecordingR2> {
        R2Contract::new(RecordingR2 {
            calls: RefCell::new(Vec::new()),
            size: Some(size),
            body: Some(body),
            abort_fails: Cell::new(false),
        })
    }

    #[tokio::test]
    async fn contract_covers_listing_size_before_body_and_multipart_lifecycle() {
        let contract = fake(4, vec![1; 4]);
        let page = contract.list("p/", None, 2).await.unwrap();
        assert_eq!(page.cursor.as_deref(), Some("next"));
        assert_eq!(page.objects[0].etag, "\"fixture-etag\"");
        assert_eq!(
            contract.head("p/o").await.unwrap().unwrap().etag,
            "\"fixture-etag\""
        );
        assert_eq!(
            contract.read_bounded("p/o", 4).await.unwrap(),
            Some(vec![1; 4])
        );
        assert_eq!(contract.create_multipart("p/o").await.unwrap(), "upload-1");
        let part = contract
            .upload_part("p/o", "upload-1", 2, b"xx")
            .await
            .unwrap();
        contract
            .complete_multipart(
                "p/o",
                "upload-1",
                &[
                    part,
                    PartTag {
                        part_number: 1,
                        etag: "etag-1".into(),
                    },
                ],
            )
            .await
            .unwrap();
        assert_eq!(
            contract.abort_multipart("p/o", "upload-1").await.unwrap(),
            MultipartAbortOutcome::Aborted
        );
        let calls = contract.adapter.calls.borrow();
        assert!(
            calls
                .windows(2)
                .any(|pair| pair[0] == "head:p/o" && pair[1] == "read:p/o")
        );
        assert!(calls.iter().any(|call| call.ends_with(":[1, 2]")));
    }

    #[tokio::test]
    async fn contract_rejects_caps_and_preserves_abort_ambiguity() {
        let oversized = fake(5, vec![1; 5]);
        assert!(oversized.read_bounded("o", 4).await.is_err());
        assert!(
            !oversized
                .adapter
                .calls
                .borrow()
                .iter()
                .any(|call| call.starts_with("read:"))
        );

        let ambiguous = fake(0, Vec::new());
        ambiguous.adapter.abort_fails.set(true);
        assert_eq!(
            ambiguous.abort_multipart("o", "u").await.unwrap(),
            MultipartAbortOutcome::PossiblyCompleted
        );
        let duplicate = vec![
            PartTag {
                part_number: 1,
                etag: "a".into(),
            },
            PartTag {
                part_number: 1,
                etag: "b".into(),
            },
        ];
        assert!(
            ambiguous
                .complete_multipart("o", "u", &duplicate)
                .await
                .is_err()
        );
    }

    fn precondition(etag: Option<&str>, size: Option<i64>) -> SurfaceDeletePrecondition {
        SurfaceDeletePrecondition {
            etag: etag.map(str::to_string),
            content_hash: None,
            size,
            expected_provider_version: Some("fixture-upload-version".into()),
            expected_incarnation: None,
        }
    }

    #[tokio::test]
    async fn contract_fences_deletion_on_observed_identity() {
        let present = fake(4, b"body".to_vec());
        let outcome = present
            .delete_if_matches("k", &precondition(Some("fixture-etag"), Some(4)))
            .await
            .unwrap();
        assert!(matches!(
            outcome,
            SurfaceDeleteOutcome::ConditionalDeleteAcknowledged { ref etag }
                if etag == "fixture-etag"
        ));
        assert_eq!(*present.adapter.calls.borrow(), vec!["head:k", "delete:k"]);

        // Neither a different ETag nor a different size deletes anything.
        let mismatched = fake(4, b"body".to_vec());
        assert!(matches!(
            mismatched
                .delete_if_matches("k", &precondition(Some("other-etag"), Some(4)))
                .await
                .unwrap(),
            SurfaceDeleteOutcome::PreconditionFailed { .. }
        ));
        assert!(matches!(
            mismatched
                .delete_if_matches("k", &precondition(Some("fixture-etag"), Some(5)))
                .await
                .unwrap(),
            SurfaceDeleteOutcome::PreconditionFailed { .. }
        ));
        assert_eq!(*mismatched.adapter.calls.borrow(), vec!["head:k", "head:k"]);

        let absent = R2Contract::new(RecordingR2 {
            calls: RefCell::new(Vec::new()),
            size: None,
            body: None,
            abort_fails: Cell::new(false),
        });
        assert!(matches!(
            absent
                .delete_if_matches("k", &precondition(Some("fixture-etag"), None))
                .await
                .unwrap(),
            SurfaceDeleteOutcome::NotFound
        ));
        assert!(
            absent
                .delete_if_matches("k", &precondition(None, Some(4)))
                .await
                .is_err()
        );
        assert_eq!(*absent.adapter.calls.borrow(), vec!["head:k"]);

        // EFF-5: expected_provider_version must match the live R2 object version
        // before deleting; a mismatched version returns PreconditionFailed.
        let version_mismatch = fake(4, b"body".to_vec());
        let mut wrong_version = precondition(Some("fixture-etag"), Some(4));
        wrong_version.expected_provider_version = Some("stale-upload-version".into());
        assert!(matches!(
            version_mismatch
                .delete_if_matches("k", &wrong_version)
                .await
                .unwrap(),
            SurfaceDeleteOutcome::PreconditionFailed { .. }
        ));
        assert_eq!(*version_mismatch.adapter.calls.borrow(), vec!["head:k"]);

        // NEW-EFF-1 / EFF-5: missing expected_provider_version fails closed
        // without issuing any R2 head or delete call.
        let missing_version = fake(4, b"body".to_vec());
        let mut no_version = precondition(Some("fixture-etag"), Some(4));
        no_version.expected_provider_version = None;
        assert!(
            missing_version
                .delete_if_matches("k", &no_version)
                .await
                .is_err()
        );
        assert!(missing_version.adapter.calls.borrow().is_empty());

        let version_match = fake(4, b"body".to_vec());
        let mut exact_version = precondition(Some("fixture-etag"), Some(4));
        exact_version.expected_provider_version = Some("fixture-upload-version".into());
        assert!(matches!(
            version_match
                .delete_if_matches("k", &exact_version)
                .await
                .unwrap(),
            SurfaceDeleteOutcome::ConditionalDeleteAcknowledged { ref etag }
                if etag == "fixture-etag"
        ));
        assert_eq!(
            *version_match.adapter.calls.borrow(),
            vec!["head:k", "delete:k"]
        );
    }
}
