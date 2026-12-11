//! Dedicated Tokio worker thread, bounded command queue, and AWS SDK dispatch.

use super::decode::{
    classify_sdk_error, decode_conditional_small_write, decode_multipart_list_page,
    decode_small_object_list_page, decode_small_versioned_object, decode_versioned_metadata,
    is_conditional_conflict, is_missing, is_no_such_upload, key_content_id,
};
use super::*;

pub(super) struct Worker {
    pub(super) commands: Mutex<Option<SyncSender<QueuedCommand>>>,
    pub(super) thread: Mutex<Option<JoinHandle<()>>>,
    pub(super) budget: Arc<CommandBudget>,
}

impl Drop for Worker {
    fn drop(&mut self) {
        if let Ok(commands) = self.commands.get_mut() {
            commands.take();
        }
        if let Ok(thread) = self.thread.get_mut()
            && let Some(thread) = thread.take()
        {
            let _ = thread.join();
        }
    }
}

pub(super) enum Command {
    Head {
        bucket: String,
        key: String,
        response: SyncSender<Result<Option<u64>, StoreError>>,
    },
    Get {
        bucket: String,
        key: String,
        response: SyncSender<Result<StoreS3ObjectDownload, StoreError>>,
    },
    PutEmpty {
        bucket: String,
        key: String,
        response: SyncSender<Result<StoreS3ConditionalPutOutcome, StoreError>>,
    },
    BeginMultipart {
        bucket: String,
        key: String,
        response: SyncSender<Result<StoreS3MultipartUpload, StoreError>>,
    },
    UploadPart {
        bucket: String,
        key: String,
        upload: String,
        part_number: u32,
        bytes: Arc<[u8]>,
        response: SyncSender<Result<StoreS3UploadedPart, StoreError>>,
    },
    CompleteMultipart {
        bucket: String,
        key: String,
        upload: String,
        parts: Vec<StoreS3UploadedPart>,
        response: SyncSender<Result<StoreS3ConditionalPutOutcome, StoreError>>,
    },
    AbortMultipart {
        bucket: String,
        key: String,
        upload: String,
        response: SyncSender<Result<(), StoreError>>,
    },
    ListMultipartUploads {
        bucket: String,
        prefix: String,
        after: Option<StoreS3MultipartListCursor>,
        maximum_items: u16,
        response: SyncSender<Result<StoreS3MultipartListPage, StoreError>>,
    },
    GetSmallVersioned {
        bucket: String,
        key: String,
        maximum_bytes: u16,
        response: SyncSender<Result<Option<StoreS3VersionedObject>, StoreError>>,
    },
    PutSmallIfAbsent {
        bucket: String,
        key: String,
        bytes: Arc<[u8]>,
        response: SyncSender<Result<StoreS3ConditionalWriteOutcome, StoreError>>,
    },
    ReplaceSmallIfVersion {
        bucket: String,
        key: String,
        expected: String,
        bytes: Arc<[u8]>,
        response: SyncSender<Result<StoreS3ConditionalWriteOutcome, StoreError>>,
    },
    ListSmallObjects {
        bucket: String,
        prefix: String,
        after: Option<StoreS3ObjectListCursor>,
        maximum_items: u16,
        response: SyncSender<Result<StoreS3ObjectListPage, StoreError>>,
    },
    HeadVersioned {
        bucket: String,
        key: String,
        response: SyncSender<Result<Option<StoreS3VersionedObjectMetadata>, StoreError>>,
    },
    DeleteIfVersion {
        bucket: String,
        key: String,
        expected: String,
        response: SyncSender<Result<StoreS3ConditionalDeleteOutcome, StoreError>>,
    },
}

pub(super) struct QueuedCommand {
    pub(super) deadline: OperationalDeadline,
    pub(super) command: Command,
    pub(super) _budget: CommandBudgetReservation,
}

impl Command {
    pub(super) fn retained_bytes(&self) -> Result<u64, StoreError> {
        let mut bytes = u64::try_from(mem::size_of::<Self>()).map_err(|_| StoreError::Quota)?;
        let mut add = |value: usize| -> Result<(), StoreError> {
            let value = u64::try_from(value).map_err(|_| StoreError::Quota)?;
            bytes = bytes.checked_add(value).ok_or(StoreError::Quota)?;
            Ok(())
        };
        match self {
            Self::Head { bucket, key, .. }
            | Self::Get { bucket, key, .. }
            | Self::PutEmpty { bucket, key, .. }
            | Self::BeginMultipart { bucket, key, .. } => {
                add(bucket.len())?;
                add(key.len())?;
            }
            Self::UploadPart {
                bucket,
                key,
                upload,
                bytes: part,
                ..
            } => {
                add(bucket.len())?;
                add(key.len())?;
                add(upload.len())?;
                add(part.len())?;
            }
            Self::CompleteMultipart {
                bucket,
                key,
                upload,
                parts,
                ..
            } => {
                add(bucket.len())?;
                add(key.len())?;
                add(upload.len())?;
                add(parts
                    .len()
                    .saturating_mul(mem::size_of::<StoreS3UploadedPart>()))?;
                for part in parts {
                    add(part.provider_tag().len())?;
                }
            }
            Self::AbortMultipart {
                bucket,
                key,
                upload,
                ..
            } => {
                add(bucket.len())?;
                add(key.len())?;
                add(upload.len())?;
            }
            Self::ListMultipartUploads {
                bucket,
                prefix,
                after,
                ..
            } => {
                add(bucket.len())?;
                add(prefix.len())?;
                if let Some(after) = after {
                    add(after.key_marker().len())?;
                    add(after.upload_id_marker().as_str().len())?;
                }
            }
            Self::GetSmallVersioned { bucket, key, .. }
            | Self::HeadVersioned { bucket, key, .. } => {
                add(bucket.len())?;
                add(key.len())?;
            }
            Self::PutSmallIfAbsent {
                bucket,
                key,
                bytes: body,
                ..
            } => {
                add(bucket.len())?;
                add(key.len())?;
                add(body.len())?;
            }
            Self::ReplaceSmallIfVersion {
                bucket,
                key,
                expected,
                bytes: body,
                ..
            } => {
                add(bucket.len())?;
                add(key.len())?;
                add(expected.len())?;
                add(body.len())?;
            }
            Self::ListSmallObjects {
                bucket,
                prefix,
                after,
                ..
            } => {
                add(bucket.len())?;
                add(prefix.len())?;
                if let Some(after) = after {
                    add(after.as_str().len())?;
                }
            }
            Self::DeleteIfVersion {
                bucket,
                key,
                expected,
                ..
            } => {
                add(bucket.len())?;
                add(key.len())?;
                add(expected.len())?;
            }
        }
        Ok(bytes)
    }

    fn respond_unavailable(self) {
        match self {
            Self::Head { response, .. } => {
                let _ = response.send(Err(StoreError::Unavailable));
            }
            Self::Get { response, .. } => {
                let _ = response.send(Err(StoreError::Unavailable));
            }
            Self::PutEmpty { response, .. } => {
                let _ = response.send(Err(StoreError::Unavailable));
            }
            Self::BeginMultipart { response, .. } => {
                let _ = response.send(Err(StoreError::Unavailable));
            }
            Self::UploadPart { response, .. } => {
                let _ = response.send(Err(StoreError::Unavailable));
            }
            Self::CompleteMultipart { response, .. } => {
                let _ = response.send(Err(StoreError::Unavailable));
            }
            Self::AbortMultipart { response, .. } => {
                let _ = response.send(Err(StoreError::Unavailable));
            }
            Self::ListMultipartUploads { response, .. } => {
                let _ = response.send(Err(StoreError::Unavailable));
            }
            Self::GetSmallVersioned { response, .. } => {
                let _ = response.send(Err(StoreError::Unavailable));
            }
            Self::PutSmallIfAbsent { response, .. }
            | Self::ReplaceSmallIfVersion { response, .. } => {
                let _ = response.send(Err(StoreError::Unavailable));
            }
            Self::ListSmallObjects { response, .. } => {
                let _ = response.send(Err(StoreError::Unavailable));
            }
            Self::HeadVersioned { response, .. } => {
                let _ = response.send(Err(StoreError::Unavailable));
            }
            Self::DeleteIfVersion { response, .. } => {
                let _ = response.send(Err(StoreError::Unavailable));
            }
        }
    }
}

pub(super) struct CommandBudget {
    pub(super) maximum: u64,
    pub(super) retained: AtomicU64,
}

impl CommandBudget {
    pub(super) const fn new(maximum: u64) -> Self {
        Self {
            maximum,
            retained: AtomicU64::new(0),
        }
    }

    pub(super) fn reserve(
        self: &Arc<Self>,
        bytes: u64,
    ) -> Result<CommandBudgetReservation, StoreError> {
        let mut current = self.retained.load(Ordering::Acquire);
        loop {
            let next = current.checked_add(bytes).ok_or(StoreError::Quota)?;
            if next > self.maximum {
                return Err(StoreError::Quota);
            }
            match self.retained.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Ok(CommandBudgetReservation {
                        budget: self.clone(),
                        bytes,
                    });
                }
                Err(observed) => current = observed,
            }
        }
    }
}

pub(super) struct CommandBudgetReservation {
    budget: Arc<CommandBudget>,
    bytes: u64,
}

impl Drop for CommandBudgetReservation {
    fn drop(&mut self) {
        self.budget.retained.fetch_sub(self.bytes, Ordering::AcqRel);
    }
}

pub(super) fn run_worker(
    client: aws_sdk_s3::Client,
    receiver: Receiver<QueuedCommand>,
    maximum_in_flight_operations: usize,
    started: SyncSender<Result<(), StoreError>>,
) {
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(_) => {
            let _ = started.send(Err(StoreError::Unavailable));
            return;
        }
    };
    if started.send(Ok(())).is_err() {
        return;
    }
    let permits = Arc::new(tokio::sync::Semaphore::new(maximum_in_flight_operations));
    loop {
        let Ok(permit) = runtime.block_on(permits.clone().acquire_owned()) else {
            break;
        };
        let Ok(queued) = receiver.recv() else {
            break;
        };
        let remaining = queued.deadline.remaining();
        if remaining.is_zero() {
            queued.command.respond_unavailable();
            continue;
        }
        let QueuedCommand {
            command,
            _budget: budget,
            ..
        } = queued;
        let client = client.clone();
        runtime.spawn(async move {
            let _permit = permit;
            let _budget = budget;
            let _ = tokio::time::timeout(remaining, handle_command(client, command)).await;
        });
    }
    runtime.shutdown_timeout(RUNTIME_SHUTDOWN_TIMEOUT);
}

pub(super) async fn handle_command(client: aws_sdk_s3::Client, command: Command) {
    match command {
        Command::Head {
            bucket,
            key,
            response,
        } => {
            let result = match client.head_object().bucket(&bucket).key(&key).send().await {
                Ok(output) => output
                    .content_length()
                    .map(|length| u64::try_from(length).map_err(|_| StoreError::Incompatible))
                    .transpose(),
                Err(error) if is_missing(&error) => Ok(None),
                Err(error) => Err(classify_sdk_error(&error)),
            };
            let _ = response.send(result);
        }
        Command::Get {
            bucket,
            key,
            response,
        } => match client.get_object().bucket(&bucket).key(&key).send().await {
            Ok(output) => {
                let Some(content_length) = output.content_length() else {
                    let _ = response.send(Err(StoreError::Incompatible));
                    return;
                };
                let Ok(logical_length) = u64::try_from(content_length) else {
                    let _ = response.send(Err(StoreError::Incompatible));
                    return;
                };
                let (chunks, reader) = mpsc::sync_channel(DOWNLOAD_CHANNEL_CHUNKS);
                if response
                    .send(Ok(StoreS3ObjectDownload::new(
                        logical_length,
                        Box::new(ChannelReader::new(reader)),
                    )))
                    .is_err()
                {
                    return;
                }
                let mut body = output.body.into_async_read();
                let mut buffer = vec![0_u8; DOWNLOAD_CHUNK_BYTES];
                loop {
                    match tokio::io::AsyncReadExt::read(&mut body, &mut buffer).await {
                        Ok(0) => {
                            let _ = send_download_chunk(&chunks, DownloadChunk::Eof).await;
                            return;
                        }
                        Ok(read) => {
                            if !send_download_chunk(
                                &chunks,
                                DownloadChunk::Bytes(buffer[..read].to_vec()),
                            )
                            .await
                            {
                                return;
                            }
                        }
                        Err(error) => {
                            let _ = send_download_chunk(&chunks, DownloadChunk::Error(error)).await;
                            return;
                        }
                    }
                }
            }
            Err(error) if is_missing(&error) => {
                let error = key_content_id(&key)
                    .map_or(StoreError::Incompatible, |id| StoreError::NotFound { id });
                let _ = response.send(Err(error));
            }
            Err(error) => {
                let _ = response.send(Err(classify_sdk_error(&error)));
            }
        },
        Command::PutEmpty {
            bucket,
            key,
            response,
        } => {
            let result = client
                .put_object()
                .bucket(&bucket)
                .key(&key)
                .if_none_match("*")
                .body(ByteStream::from_static(&[]))
                .send()
                .await;
            let _ = response.send(match result {
                Ok(_) => Ok(StoreS3ConditionalPutOutcome::Created),
                Err(error) if is_conditional_conflict(&error) => {
                    Ok(StoreS3ConditionalPutOutcome::AlreadyExists)
                }
                Err(error) => Err(classify_sdk_error(&error)),
            });
        }
        Command::BeginMultipart {
            bucket,
            key,
            response,
        } => {
            let result = client
                .create_multipart_upload()
                .bucket(&bucket)
                .key(&key)
                .send()
                .await;
            let _ = response.send(match result {
                Ok(output) => output
                    .upload_id()
                    .ok_or(StoreError::Incompatible)
                    .and_then(StoreS3MultipartUpload::new),
                Err(error) => Err(classify_sdk_error(&error)),
            });
        }
        Command::UploadPart {
            bucket,
            key,
            upload,
            part_number,
            bytes,
            response,
        } => {
            let Ok(part_number_i32) = i32::try_from(part_number) else {
                let _ = response.send(Err(StoreError::Incompatible));
                return;
            };
            let result = client
                .upload_part()
                .bucket(&bucket)
                .key(&key)
                .upload_id(&upload)
                .part_number(part_number_i32)
                .body(ByteStream::from(bytes.to_vec()))
                .send()
                .await;
            let _ = response.send(match result {
                Ok(output) => output
                    .e_tag()
                    .ok_or(StoreError::Incompatible)
                    .and_then(|tag| StoreS3UploadedPart::new(part_number, tag)),
                Err(error) => Err(classify_sdk_error(&error)),
            });
        }
        Command::CompleteMultipart {
            bucket,
            key,
            upload,
            parts,
            response,
        } => {
            let mut completed = Vec::with_capacity(parts.len());
            for part in &parts {
                let Ok(part_number) = i32::try_from(part.part_number()) else {
                    let _ = response.send(Err(StoreError::Incompatible));
                    return;
                };
                completed.push(
                    aws_sdk_s3::types::CompletedPart::builder()
                        .part_number(part_number)
                        .e_tag(part.provider_tag())
                        .build(),
                );
            }
            let result = client
                .complete_multipart_upload()
                .bucket(&bucket)
                .key(&key)
                .upload_id(&upload)
                .if_none_match("*")
                .multipart_upload(
                    aws_sdk_s3::types::CompletedMultipartUpload::builder()
                        .set_parts(Some(completed))
                        .build(),
                )
                .send()
                .await;
            let _ = response.send(match result {
                Ok(_) => Ok(StoreS3ConditionalPutOutcome::Created),
                Err(error) if is_conditional_conflict(&error) => {
                    Ok(StoreS3ConditionalPutOutcome::AlreadyExists)
                }
                Err(error) if is_no_such_upload(&error) => {
                    match client.head_object().bucket(&bucket).key(&key).send().await {
                        Ok(output) if output.content_length().is_some() => {
                            Ok(StoreS3ConditionalPutOutcome::AlreadyExists)
                        }
                        Ok(_) => Err(StoreError::Incompatible),
                        Err(head_error) if is_missing(&head_error) => Err(StoreError::Incompatible),
                        Err(head_error) => Err(classify_sdk_error(&head_error)),
                    }
                }
                Err(error) => Err(classify_sdk_error(&error)),
            });
        }
        Command::AbortMultipart {
            bucket,
            key,
            upload,
            response,
        } => {
            let result = client
                .abort_multipart_upload()
                .bucket(&bucket)
                .key(&key)
                .upload_id(&upload)
                .send()
                .await;
            let _ = response.send(match result {
                Ok(_) => Ok(()),
                Err(error) if is_no_such_upload(&error) => Ok(()),
                Err(error) => Err(classify_sdk_error(&error)),
            });
        }
        Command::ListMultipartUploads {
            bucket,
            prefix,
            after,
            maximum_items,
            response,
        } => {
            let mut request = client
                .list_multipart_uploads()
                .bucket(&bucket)
                .prefix(&prefix)
                .max_uploads(i32::from(maximum_items));
            if let Some(after) = &after {
                request = request
                    .key_marker(after.key_marker())
                    .upload_id_marker(after.upload_id_marker().as_str());
            }
            let result = match request.send().await {
                Ok(output) => decode_multipart_list_page(
                    &bucket,
                    &prefix,
                    after.as_ref(),
                    maximum_items,
                    &output,
                ),
                Err(error) => Err(classify_sdk_error(&error)),
            };
            let _ = response.send(result);
        }
        Command::GetSmallVersioned {
            bucket,
            key,
            maximum_bytes,
            response,
        } => {
            let result = match client.get_object().bucket(&bucket).key(&key).send().await {
                Ok(output) => decode_small_versioned_object(output, maximum_bytes)
                    .await
                    .map(Some),
                Err(error) if is_missing(&error) => Ok(None),
                Err(error) => Err(classify_sdk_error(&error)),
            };
            let _ = response.send(result);
        }
        Command::PutSmallIfAbsent {
            bucket,
            key,
            bytes,
            response,
        } => {
            let result = client
                .put_object()
                .bucket(&bucket)
                .key(&key)
                .if_none_match("*")
                .body(ByteStream::from(bytes.to_vec()))
                .send()
                .await;
            let _ = response.send(decode_conditional_small_write(result));
        }
        Command::ReplaceSmallIfVersion {
            bucket,
            key,
            expected,
            bytes,
            response,
        } => {
            let result = client
                .put_object()
                .bucket(&bucket)
                .key(&key)
                .if_match(expected)
                .body(ByteStream::from(bytes.to_vec()))
                .send()
                .await;
            let _ = response.send(decode_conditional_small_write(result));
        }
        Command::ListSmallObjects {
            bucket,
            prefix,
            after,
            maximum_items,
            response,
        } => {
            let mut request = client
                .list_objects_v2()
                .bucket(&bucket)
                .prefix(&prefix)
                .max_keys(i32::from(maximum_items));
            if let Some(after) = &after {
                request = request.continuation_token(after.as_str());
            }
            let result = match request.send().await {
                Ok(output) => decode_small_object_list_page(
                    &bucket,
                    &prefix,
                    after.as_ref(),
                    maximum_items,
                    &output,
                ),
                Err(error) => Err(classify_sdk_error(&error)),
            };
            let _ = response.send(result);
        }
        Command::HeadVersioned {
            bucket,
            key,
            response,
        } => {
            let result = match client.head_object().bucket(&bucket).key(&key).send().await {
                Ok(output) => decode_versioned_metadata(&output).map(Some),
                Err(error) if is_missing(&error) => Ok(None),
                Err(error) => Err(classify_sdk_error(&error)),
            };
            let _ = response.send(result);
        }
        Command::DeleteIfVersion {
            bucket,
            key,
            expected,
            response,
        } => {
            let result = client
                .delete_object()
                .bucket(&bucket)
                .key(&key)
                .if_match(expected)
                .send()
                .await;
            let _ = response.send(match result {
                Ok(_) => Ok(StoreS3ConditionalDeleteOutcome::Deleted),
                Err(error) if is_conditional_conflict(&error) => {
                    Ok(StoreS3ConditionalDeleteOutcome::PreconditionFailed)
                }
                Err(error) => Err(classify_sdk_error(&error)),
            });
        }
    }
}
