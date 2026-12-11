//! Synchronous `crucible-store` S3 trait implementations for the AWS SDK worker.

use super::worker::Command;
use super::*;

impl StoreS3Client for AwsSdkS3Client {
    fn endpoint_id(&self) -> &StoreS3EndpointId {
        &self.endpoint
    }

    fn head_object(&self, bucket: &str, key: &str) -> Result<Option<u64>, StoreError> {
        let (bucket, key) = request_location(bucket, key)?;
        let retained = retained_lengths(&[bucket.len(), key.len()])?;
        self.call(retained, |response| Command::Head {
            bucket,
            key,
            response,
        })
    }

    fn get_object(&self, bucket: &str, key: &str) -> Result<StoreS3ObjectDownload, StoreError> {
        let (bucket, key) = request_location(bucket, key)?;
        let retained = retained_lengths(&[bucket.len(), key.len()])?;
        self.call(retained, |response| Command::Get {
            bucket,
            key,
            response,
        })
    }

    fn put_empty_if_absent(
        &self,
        bucket: &str,
        key: &str,
    ) -> Result<StoreS3ConditionalPutOutcome, StoreError> {
        let (bucket, key) = request_location(bucket, key)?;
        let retained = retained_lengths(&[bucket.len(), key.len()])?;
        self.call(retained, |response| Command::PutEmpty {
            bucket,
            key,
            response,
        })
    }

    fn begin_multipart(
        &self,
        bucket: &str,
        key: &str,
    ) -> Result<StoreS3MultipartUpload, StoreError> {
        let (bucket, key) = request_location(bucket, key)?;
        let retained = retained_lengths(&[bucket.len(), key.len()])?;
        self.call(retained, |response| Command::BeginMultipart {
            bucket,
            key,
            response,
        })
    }

    fn upload_part(
        &self,
        bucket: &str,
        key: &str,
        upload: &StoreS3MultipartUpload,
        part_number: u32,
        bytes: Arc<[u8]>,
    ) -> Result<StoreS3UploadedPart, StoreError> {
        if bytes.len() > MAX_MULTIPART_PART_BYTES {
            return Err(StoreError::Quota);
        }
        let (bucket, key) = request_location(bucket, key)?;
        let retained =
            retained_lengths(&[bucket.len(), key.len(), upload.as_str().len(), bytes.len()])?;
        self.call(retained, |response| Command::UploadPart {
            bucket,
            key,
            upload: upload.as_str().to_string(),
            part_number,
            bytes,
            response,
        })
    }

    fn complete_multipart_if_absent(
        &self,
        bucket: &str,
        key: &str,
        upload: &StoreS3MultipartUpload,
        parts: &[StoreS3UploadedPart],
    ) -> Result<StoreS3ConditionalPutOutcome, StoreError> {
        if parts.len() > MAX_MULTIPART_PARTS {
            return Err(StoreError::Quota);
        }
        let (bucket, key) = request_location(bucket, key)?;
        let part_struct_bytes = parts
            .len()
            .checked_mul(mem::size_of::<StoreS3UploadedPart>())
            .ok_or(StoreError::Quota)?;
        let mut retained = retained_lengths(&[
            bucket.len(),
            key.len(),
            upload.as_str().len(),
            part_struct_bytes,
        ])?;
        for part in parts {
            retained = retained
                .checked_add(
                    u64::try_from(part.provider_tag().len()).map_err(|_| StoreError::Quota)?,
                )
                .ok_or(StoreError::Quota)?;
        }
        self.call(retained, |response| Command::CompleteMultipart {
            bucket,
            key,
            upload: upload.as_str().to_string(),
            parts: parts.to_vec(),
            response,
        })
    }

    fn abort_multipart(
        &self,
        bucket: &str,
        key: &str,
        upload: &StoreS3MultipartUpload,
    ) -> Result<(), StoreError> {
        let (bucket, key) = request_location(bucket, key)?;
        let retained = retained_lengths(&[bucket.len(), key.len(), upload.as_str().len()])?;
        self.call(retained, |response| Command::AbortMultipart {
            bucket,
            key,
            upload: upload.as_str().to_string(),
            response,
        })
    }

    fn list_multipart_uploads(
        &self,
        bucket: &str,
        prefix: &str,
        after: Option<&StoreS3MultipartListCursor>,
        maximum_items: u16,
    ) -> Result<StoreS3MultipartListPage, StoreError> {
        if maximum_items == 0 || maximum_items > MAX_S3_MULTIPART_LIST_ITEMS {
            return Err(StoreError::Quota);
        }
        let (bucket, prefix) = request_location(bucket, prefix)?;
        let mut retained = retained_lengths(&[bucket.len(), prefix.len()])?;
        if let Some(after) = after {
            retained = retained
                .checked_add(retained_lengths(&[
                    after.key_marker().len(),
                    after.upload_id_marker().as_str().len(),
                ])?)
                .ok_or(StoreError::Quota)?;
        }
        let after = after.cloned();
        self.call(retained, |response| Command::ListMultipartUploads {
            bucket,
            prefix,
            after,
            maximum_items,
            response,
        })
    }
}

impl StoreS3StrongCasClient for AwsSdkS3StrongCasClient {
    fn endpoint_id(&self) -> &StoreS3EndpointId {
        &self.client.endpoint
    }

    fn get_small_versioned_object(
        &self,
        bucket: &str,
        key: &str,
        maximum_bytes: u16,
    ) -> Result<Option<StoreS3VersionedObject>, StoreError> {
        if maximum_bytes == 0 || usize::from(maximum_bytes) > MAX_STRONG_CAS_OBJECT_BYTES {
            return Err(StoreError::Quota);
        }
        let (bucket, key) = request_location(bucket, key)?;
        let retained = retained_lengths(&[bucket.len(), key.len()])?;
        self.client
            .call(retained, |response| Command::GetSmallVersioned {
                bucket,
                key,
                maximum_bytes,
                response,
            })
    }

    fn put_small_if_absent(
        &self,
        bucket: &str,
        key: &str,
        bytes: Arc<[u8]>,
    ) -> Result<StoreS3ConditionalWriteOutcome, StoreError> {
        if bytes.len() > MAX_STRONG_CAS_OBJECT_BYTES {
            return Err(StoreError::Quota);
        }
        let (bucket, key) = request_location(bucket, key)?;
        let retained = retained_lengths(&[bucket.len(), key.len(), bytes.len()])?;
        self.client
            .call(retained, |response| Command::PutSmallIfAbsent {
                bucket,
                key,
                bytes,
                response,
            })
    }

    fn replace_small_if_version(
        &self,
        bucket: &str,
        key: &str,
        expected: &StoreS3ObjectVersion,
        bytes: Arc<[u8]>,
    ) -> Result<StoreS3ConditionalWriteOutcome, StoreError> {
        if bytes.len() > MAX_STRONG_CAS_OBJECT_BYTES {
            return Err(StoreError::Quota);
        }
        let (bucket, key) = request_location(bucket, key)?;
        let retained = retained_lengths(&[
            bucket.len(),
            key.len(),
            expected.as_str().len(),
            bytes.len(),
        ])?;
        self.client
            .call(retained, |response| Command::ReplaceSmallIfVersion {
                bucket,
                key,
                expected: expected.as_str().to_string(),
                bytes,
                response,
            })
    }

    fn begin_small_object_scan(
        &self,
        bucket: &str,
        prefix: &str,
    ) -> Result<Box<dyn StoreS3ObjectScan + '_>, StoreError> {
        let (bucket, prefix) = request_location(bucket, prefix)?;
        let deadline = OperationalDeadline::after(self.client.operation_timeout)
            .ok_or(StoreError::Unavailable)?;
        Ok(Box::new(AwsSdkS3StrongCasScan {
            client: self.client.clone(),
            bucket,
            prefix,
            after: None,
            deadline,
            finished: false,
        }))
    }
}

struct AwsSdkS3StrongCasScan {
    client: Arc<AwsSdkS3Client>,
    bucket: String,
    prefix: String,
    after: Option<StoreS3ObjectListCursor>,
    deadline: OperationalDeadline,
    finished: bool,
}

impl StoreS3ObjectScan for AwsSdkS3StrongCasScan {
    fn next_page(&mut self, maximum_items: u16) -> Result<StoreS3ObjectListPage, StoreError> {
        if self.finished {
            return Err(StoreError::Incompatible);
        }
        if maximum_items == 0 || maximum_items > MAX_S3_OBJECT_LIST_ITEMS {
            return Err(StoreError::Quota);
        }
        let mut retained = retained_lengths(&[self.bucket.len(), self.prefix.len()])?;
        if let Some(after) = &self.after {
            retained = retained
                .checked_add(retained_lengths(&[after.as_str().len()])?)
                .ok_or(StoreError::Quota)?;
        }
        let bucket = self.bucket.clone();
        let prefix = self.prefix.clone();
        let after = self.after.clone();
        let page = self.client.call_at(self.deadline, retained, |response| {
            Command::ListSmallObjects {
                bucket,
                prefix,
                after,
                maximum_items,
                response,
            }
        })?;
        self.after = page.next().cloned();
        self.finished = self.after.is_none();
        Ok(page)
    }

    fn get_small_versioned_object(
        &self,
        key: &str,
        maximum_bytes: u16,
    ) -> Result<Option<StoreS3VersionedObject>, StoreError> {
        if maximum_bytes == 0 || usize::from(maximum_bytes) > MAX_STRONG_CAS_OBJECT_BYTES {
            return Err(StoreError::Quota);
        }
        let (_bucket, key) = request_location(&self.bucket, key)?;
        let bucket = self.bucket.clone();
        let retained = retained_lengths(&[bucket.len(), key.len()])?;
        self.client.call_at(self.deadline, retained, |response| {
            Command::GetSmallVersioned {
                bucket,
                key,
                maximum_bytes,
                response,
            }
        })
    }

    fn head_versioned_object(
        &self,
        key: &str,
    ) -> Result<Option<StoreS3VersionedObjectMetadata>, StoreError> {
        let (_bucket, key) = request_location(&self.bucket, key)?;
        let bucket = self.bucket.clone();
        let retained = retained_lengths(&[bucket.len(), key.len()])?;
        self.client
            .call_at(self.deadline, retained, |response| Command::HeadVersioned {
                bucket,
                key,
                response,
            })
    }
}

impl StoreS3BlobAdminClient for AwsSdkS3StrongCasClient {
    fn head_versioned_object(
        &self,
        bucket: &str,
        key: &str,
    ) -> Result<Option<StoreS3VersionedObjectMetadata>, StoreError> {
        let (bucket, key) = request_location(bucket, key)?;
        let retained = retained_lengths(&[bucket.len(), key.len()])?;
        self.client
            .call(retained, |response| Command::HeadVersioned {
                bucket,
                key,
                response,
            })
    }

    fn delete_object_if_version(
        &self,
        bucket: &str,
        key: &str,
        expected: &StoreS3ObjectVersion,
    ) -> Result<StoreS3ConditionalDeleteOutcome, StoreError> {
        let (bucket, key) = request_location(bucket, key)?;
        let retained = retained_lengths(&[bucket.len(), key.len(), expected.as_str().len()])?;
        self.client
            .call(retained, |response| Command::DeleteIfVersion {
                bucket,
                key,
                expected: expected.as_str().to_string(),
                response,
            })
    }
}
