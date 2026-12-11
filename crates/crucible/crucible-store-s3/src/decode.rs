//! S3 SDK response decoding and error classification helpers.

use super::*;

pub(super) fn decode_versioned_metadata(
    output: &aws_sdk_s3::operation::head_object::HeadObjectOutput,
) -> Result<StoreS3VersionedObjectMetadata, StoreError> {
    let logical_length = output
        .content_length()
        .ok_or(StoreError::Incompatible)
        .and_then(|length| u64::try_from(length).map_err(|_| StoreError::Incompatible))?;
    let version = output
        .e_tag()
        .ok_or(StoreError::Incompatible)
        .and_then(StoreS3ObjectVersion::new)?;
    Ok(StoreS3VersionedObjectMetadata::new(logical_length, version))
}

pub(super) async fn decode_small_versioned_object(
    output: aws_sdk_s3::operation::get_object::GetObjectOutput,
    maximum_bytes: u16,
) -> Result<StoreS3VersionedObject, StoreError> {
    let length = output
        .content_length()
        .ok_or(StoreError::Incompatible)
        .and_then(|length| usize::try_from(length).map_err(|_| StoreError::Incompatible))?;
    if length > usize::from(maximum_bytes) {
        return Err(StoreError::Quota);
    }
    let version = output
        .e_tag()
        .ok_or(StoreError::Incompatible)
        .and_then(StoreS3ObjectVersion::new)?;
    let mut reader = output.body.into_async_read();
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(length)
        .map_err(|_| StoreError::Quota)?;
    let mut limited =
        tokio::io::AsyncReadExt::take(&mut reader, u64::from(maximum_bytes).saturating_add(1));
    tokio::io::AsyncReadExt::read_to_end(&mut limited, &mut bytes)
        .await
        .map_err(|_| StoreError::Unavailable)?;
    if bytes.len() != length {
        return Err(StoreError::Incompatible);
    }
    StoreS3VersionedObject::new(Arc::from(bytes), version)
}

pub(super) fn decode_conditional_small_write<E, R>(
    result: Result<aws_sdk_s3::operation::put_object::PutObjectOutput, SdkError<E, R>>,
) -> Result<StoreS3ConditionalWriteOutcome, StoreError>
where
    E: ProvideErrorMetadata,
{
    match result {
        Ok(output) => output
            .e_tag()
            .ok_or(StoreError::Incompatible)
            .and_then(StoreS3ObjectVersion::new)
            .map(StoreS3ConditionalWriteOutcome::Committed),
        Err(error) if is_conditional_conflict(&error) => {
            Ok(StoreS3ConditionalWriteOutcome::PreconditionFailed)
        }
        Err(error) => Err(classify_sdk_error(&error)),
    }
}

pub(super) fn decode_small_object_list_page(
    bucket: &str,
    prefix: &str,
    after: Option<&StoreS3ObjectListCursor>,
    maximum_items: u16,
    output: &aws_sdk_s3::operation::list_objects_v2::ListObjectsV2Output,
) -> Result<StoreS3ObjectListPage, StoreError> {
    let expected_after = after.map(StoreS3ObjectListCursor::as_str);
    let key_count = output
        .key_count()
        .ok_or(StoreError::Incompatible)
        .and_then(|count| usize::try_from(count).map_err(|_| StoreError::Incompatible))?;
    if output.name() != Some(bucket)
        || output.prefix() != Some(prefix)
        || output.max_keys() != Some(i32::from(maximum_items))
        || output.continuation_token() != expected_after
        || key_count != output.contents().len()
        || key_count > usize::from(maximum_items)
    {
        return Err(StoreError::Incompatible);
    }
    let keys = output
        .contents()
        .iter()
        .map(|object| {
            object
                .key()
                .map(str::to_string)
                .ok_or(StoreError::Incompatible)
        })
        .collect::<Result<Vec<_>, StoreError>>()?;
    let next = match output.is_truncated() {
        Some(true) => Some(StoreS3ObjectListCursor::new(
            output
                .next_continuation_token()
                .ok_or(StoreError::Incompatible)?,
        )?),
        Some(false) if output.next_continuation_token().is_none() => None,
        _ => return Err(StoreError::Incompatible),
    };
    StoreS3ObjectListPage::new(keys, next, after, maximum_items)
}

pub(super) fn decode_multipart_list_page(
    bucket: &str,
    prefix: &str,
    after: Option<&StoreS3MultipartListCursor>,
    maximum_items: u16,
    output: &aws_sdk_s3::operation::list_multipart_uploads::ListMultipartUploadsOutput,
) -> Result<StoreS3MultipartListPage, StoreError> {
    let expected_key_marker = after.map(StoreS3MultipartListCursor::key_marker);
    let expected_upload_marker = after.map(|cursor| cursor.upload_id_marker().as_str());
    if output.bucket() != Some(bucket)
        || output.prefix() != Some(prefix)
        || output.max_uploads() != Some(i32::from(maximum_items))
        || output.key_marker() != expected_key_marker
        || output.upload_id_marker() != expected_upload_marker
        || output.uploads().len() > usize::from(maximum_items)
    {
        return Err(StoreError::Incompatible);
    }
    let uploads = output
        .uploads()
        .iter()
        .map(|upload| {
            let key = upload.key().ok_or(StoreError::Incompatible)?;
            let upload = upload
                .upload_id()
                .ok_or(StoreError::Incompatible)
                .and_then(StoreS3MultipartUpload::new)?;
            StoreS3MultipartUploadRecord::new(key, upload)
        })
        .collect::<Result<Vec<_>, StoreError>>()?;
    let next = match output.is_truncated() {
        Some(true) => Some(StoreS3MultipartListCursor::new(
            output.next_key_marker().ok_or(StoreError::Incompatible)?,
            output
                .next_upload_id_marker()
                .ok_or(StoreError::Incompatible)
                .and_then(StoreS3MultipartUpload::new)?,
        )?),
        Some(false)
            if output.next_key_marker().is_none() && output.next_upload_id_marker().is_none() =>
        {
            None
        }
        _ => return Err(StoreError::Incompatible),
    };
    StoreS3MultipartListPage::new(uploads, next, after, maximum_items)
}

pub(super) fn key_content_id(key: &str) -> Option<ContentId> {
    key.rsplit('/')
        .next()
        .and_then(|value| ContentId::parse(value).ok())
}

pub(super) fn service_code<E, R>(error: &SdkError<E, R>) -> Option<&str>
where
    E: ProvideErrorMetadata,
{
    error
        .as_service_error()
        .and_then(ProvideErrorMetadata::code)
}

pub(super) fn is_missing<E, R>(error: &SdkError<E, R>) -> bool
where
    E: ProvideErrorMetadata,
{
    matches!(service_code(error), Some("NoSuchKey" | "NotFound" | "404"))
}

pub(super) fn is_conditional_conflict<E, R>(error: &SdkError<E, R>) -> bool
where
    E: ProvideErrorMetadata,
{
    matches!(
        service_code(error),
        Some("PreconditionFailed" | "ConditionalRequestConflict")
    )
}

pub(super) fn is_no_such_upload<E, R>(error: &SdkError<E, R>) -> bool
where
    E: ProvideErrorMetadata,
{
    service_code(error) == Some("NoSuchUpload")
}

pub(super) fn classify_sdk_error<E, R>(error: &SdkError<E, R>) -> StoreError
where
    E: ProvideErrorMetadata,
{
    match error {
        SdkError::ConstructionFailure(_) => StoreError::Incompatible,
        SdkError::TimeoutError(_) | SdkError::DispatchFailure(_) | SdkError::ResponseError(_) => {
            StoreError::Unavailable
        }
        SdkError::ServiceError(_) => match service_code(error) {
            Some(
                "AccessDenied"
                | "ExpiredToken"
                | "InvalidAccessKeyId"
                | "InvalidToken"
                | "SignatureDoesNotMatch"
                | "Unauthorized",
            ) => StoreError::Unauthorized,
            Some(
                "InternalError"
                | "RequestTimeout"
                | "ServiceUnavailable"
                | "SlowDown"
                | "Throttling"
                | "TooManyRequestsException",
            ) => StoreError::Unavailable,
            _ => StoreError::Incompatible,
        },
        _ => StoreError::Incompatible,
    }
}
