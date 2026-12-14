//! S3 multipart upload backend and AWS SDK configuration/error helpers.

use anyhow::Context;
use tokio::io::AsyncReadExt;

use super::*;
use crate::multipart::resume;

/// Adapts the S3 multipart RPCs to the backend-neutral upload manager.
pub(super) struct S3MultipartBackend<'a> {
    pub(super) client: &'a aws_sdk_s3::Client,
    pub(super) bucket: &'a str,
    pub(super) key: &'a str,
    pub(super) diagnostic: &'a str,
    pub(super) headers: &'a [(String, String)],
    pub(super) part_size: u64,
    pub(super) journal: resume::ResumeJournal,
    pub(super) checkpoint: Mutex<Option<resume::Checkpoint>>,
    pub(super) source_size: u64,
    pub(super) source_sha256: String,
    pub(super) already_complete: Mutex<bool>,
}

impl S3MultipartBackend<'_> {
    async fn exact_final_object_exists(&self) -> Result<bool> {
        use sha2::Digest as _;
        let response = match self
            .client
            .get_object()
            .bucket(self.bucket)
            .key(self.key)
            .send()
            .await
        {
            Ok(response) => response,
            Err(error)
                if error
                    .as_service_error()
                    .is_some_and(|service| service.code() == Some("NoSuchKey")) =>
            {
                return Ok(false);
            }
            Err(error) => {
                return Err(s3_operation_error(
                    "GetObject recovery",
                    &format!("{}/{}", self.bucket, self.key),
                    self.diagnostic,
                    error,
                ));
            }
        };
        let mut body = response.body.into_async_read();
        let mut sha256 = sha2::Sha256::new();
        let mut size = 0_u64;
        let mut buffer = [0_u8; 128 * 1024];
        loop {
            let count = body.read(&mut buffer).await?;
            if count == 0 {
                break;
            }
            size = size
                .checked_add(u64::try_from(count)?)
                .context("S3 recovery object size overflow")?;
            anyhow::ensure!(
                size <= self.source_size,
                "S3 recovery found conflicting object bytes"
            );
            sha256.update(&buffer[..count]);
        }
        anyhow::ensure!(
            size == self.source_size && hex::encode(sha256.finalize()) == self.source_sha256,
            "S3 recovery found conflicting object bytes"
        );
        Ok(true)
    }
}

#[async_trait]
impl MultipartBackend for S3MultipartBackend<'_> {
    type Session = String;
    type Part = aws_sdk_s3::types::CompletedPart;

    async fn begin(&self, _size: u64) -> Result<MultipartAdmission<Self::Session>> {
        if let Some(checkpoint) = self.journal.read()? {
            let session = self
                .client
                .list_parts()
                .bucket(self.bucket)
                .key(self.key)
                .upload_id(&checkpoint.upload_id)
                .max_parts(1)
                .send()
                .await;
            if let Err(error) = session {
                if !error
                    .as_service_error()
                    .is_some_and(|service| service.code() == Some("NoSuchUpload"))
                {
                    return Err(s3_operation_error(
                        "ListParts continuation",
                        &format!("{}/{}", self.bucket, self.key),
                        self.diagnostic,
                        error,
                    ));
                }
                if self.exact_final_object_exists().await? {
                    self.journal.clear()?;
                    *self
                        .already_complete
                        .lock()
                        .map_err(|_| anyhow::anyhow!("S3 checkpoint lock poisoned"))? = true;
                    return Ok(MultipartAdmission {
                        session: checkpoint.upload_id,
                        part_size: self.part_size,
                        next_part_number: u32::try_from(self.source_size.div_ceil(self.part_size))?
                            + 1,
                        state: MultipartSessionState::Completing,
                    });
                }
                self.journal.clear()?;
                // NoSuchUpload confirms the provider discarded only this session.
                // Admission below starts a fresh transfer of the identical object.
            } else {
                anyhow::ensure!(
                    checkpoint.part_size == self.part_size && !checkpoint.upload_id.is_empty(),
                    "S3 durable multipart geometry changed"
                );
                let mut next_part_number = 1;
                for (part, etag) in &checkpoint.parts {
                    anyhow::ensure!(
                        *part == next_part_number && !etag.is_empty(),
                        "S3 multipart checkpoint is invalid"
                    );
                    next_part_number = next_part_number
                        .checked_add(1)
                        .context("S3 multipart progress overflow")?;
                }
                let session = checkpoint.upload_id.clone();
                *self
                    .checkpoint
                    .lock()
                    .map_err(|_| anyhow::anyhow!("S3 checkpoint lock poisoned"))? =
                    Some(checkpoint);
                return Ok(MultipartAdmission {
                    session,
                    part_size: self.part_size,
                    next_part_number,
                    state: MultipartSessionState::Active,
                });
            }
        }
        let location = format!("{}/{}", self.bucket, self.key);
        let create = self
            .client
            .create_multipart_upload()
            .bucket(self.bucket)
            .key(self.key);
        let create = apply_create_multipart_headers(create, self.headers);
        let response = create.send().await.map_err(|error| {
            s3_operation_error("CreateMultipartUpload", &location, self.diagnostic, error)
        })?;
        let upload_id = response
            .upload_id()
            .context("S3 CreateMultipartUpload returned no upload id")?
            .to_string();

        let checkpoint = resume::Checkpoint {
            upload_id: upload_id.clone(),
            part_size: self.part_size,
            parts: Vec::new(),
        };
        self.journal.write(&checkpoint)?;
        *self
            .checkpoint
            .lock()
            .map_err(|_| anyhow::anyhow!("S3 checkpoint lock poisoned"))? = Some(checkpoint);
        Ok(MultipartAdmission {
            session: upload_id,
            part_size: self.part_size,
            next_part_number: 1,
            state: MultipartSessionState::Active,
        })
    }

    async fn upload_part(
        &self,
        upload_id: &Self::Session,
        part_number: u32,
        _offset: u64,
        bytes: Bytes,
    ) -> Result<Self::Part> {
        let part_number = i32::try_from(part_number).context("S3 part number exceeds i32")?;
        let location = format!("{}/{}", self.bucket, self.key);
        let response = self
            .client
            .upload_part()
            .bucket(self.bucket)
            .key(self.key)
            .upload_id(upload_id)
            .part_number(part_number)
            .body(bytes.into())
            .send()
            .await
            .map_err(|error| {
                s3_operation_error(
                    &format!("UploadPart (part {part_number})"),
                    &location,
                    self.diagnostic,
                    error,
                )
            })?;
        let etag = response
            .e_tag()
            .with_context(|| format!("S3 UploadPart returned no ETag for part {part_number}"))?;

        let mut checkpoint = self
            .checkpoint
            .lock()
            .map_err(|_| anyhow::anyhow!("S3 checkpoint lock poisoned"))?;
        let checkpoint = checkpoint
            .as_mut()
            .context("S3 multipart session was not admitted")?;
        anyhow::ensure!(
            part_number == i32::try_from(checkpoint.parts.len())? + 1,
            "S3 durable multipart receipts must be contiguous"
        );
        checkpoint
            .parts
            .push((u32::try_from(part_number)?, etag.to_owned()));
        self.journal.write(checkpoint)?;

        Ok(aws_sdk_s3::types::CompletedPart::builder()
            .part_number(part_number)
            .e_tag(etag)
            .build())
    }

    async fn complete(&self, upload_id: &Self::Session, _parts: &[Self::Part]) -> Result<()> {
        if *self
            .already_complete
            .lock()
            .map_err(|_| anyhow::anyhow!("S3 checkpoint lock poisoned"))?
        {
            return Ok(());
        }
        let location = format!("{}/{}", self.bucket, self.key);
        let accepted = self
            .checkpoint
            .lock()
            .map_err(|_| anyhow::anyhow!("S3 checkpoint lock poisoned"))?
            .as_ref()
            .context("S3 multipart session was not admitted")?
            .parts
            .clone();
        let completed = aws_sdk_s3::types::CompletedMultipartUpload::builder()
            .set_parts(Some(
                accepted
                    .iter()
                    .map(|(number, etag)| {
                        aws_sdk_s3::types::CompletedPart::builder()
                            .part_number(*number as i32)
                            .e_tag(etag)
                            .build()
                    })
                    .collect(),
            ))
            .build();
        let mut complete = self
            .client
            .complete_multipart_upload()
            .bucket(self.bucket)
            .key(self.key)
            .upload_id(upload_id)
            .multipart_upload(completed);
        for (name, value) in self.headers {
            if name.eq_ignore_ascii_case("if-none-match") {
                complete = complete.if_none_match(value);
            }
            if name.eq_ignore_ascii_case("if-match") {
                complete = complete.if_match(value);
            }
        }
        complete.send().await.map_err(|error| {
            s3_operation_error("CompleteMultipartUpload", &location, self.diagnostic, error)
        })?;
        self.journal.clear()?;
        Ok(())
    }

    async fn abort(&self, upload_id: &Self::Session) -> Result<()> {
        let location = format!("{}/{}", self.bucket, self.key);
        self.client
            .abort_multipart_upload()
            .bucket(self.bucket)
            .key(self.key)
            .upload_id(upload_id)
            .send()
            .await
            .map_err(|error| {
                s3_operation_error("AbortMultipartUpload", &location, self.diagnostic, error)
            })?;
        Ok(())
    }
}

/// Requires the SDK's native resolver, including service-specific profile overrides.
pub(super) fn native_aws_configuration(config: &aws_config::SdkConfig) -> Result<bool> {
    Ok(configured_s3_endpoint(config)?.is_none())
}

/// Resolves the same service-before-global endpoint precedence as the SDK.
pub(super) fn configured_s3_endpoint(config: &aws_config::SdkConfig) -> Result<Option<String>> {
    let key = aws_types::service_config::ServiceConfigKey::builder()
        .service_id("S3")
        .env("AWS_ENDPOINT_URL")
        .profile("endpoint_url")
        .build()?;
    Ok(config
        .service_config()
        .and_then(|service| service.load_config(key))
        .or_else(|| config.endpoint_url().map(str::to_owned)))
}

/// Describes where an S3 request is sent, for diagnostics.
///
/// A `None` endpoint means the request targets real AWS S3, which is the
/// usual cause of a surprising `403` when the credentials belong to an
/// S3-compatible store (Cloudflare R2, MinIO): naming the endpoint in an
/// error turns a misrouted request into an obvious fix.
pub(super) fn s3_target(auth: Option<&Credential>) -> String {
    match auth {
        Some(Credential::AwsSigV4 {
            region, endpoint, ..
        }) => match endpoint {
            Some(endpoint) => format!("endpoint {endpoint} (region {region})"),
            None => format!("the default AWS S3 endpoint (region {region})"),
        },
        _ => "the default AWS credential chain endpoint".to_string(),
    }
}

/// Builds an actionable error for a failed S3 `operation` on `location`
/// (`bucket/key`) sent to `target` (see [`s3_target`]).
///
/// S3-compatible stores answer some requests — notably `HEAD`, which carries
/// no body — with a status the SDK cannot map to a modeled error, leaving the
/// opaque `Unhandled` variant whose `Display` is just `"unhandled error"`.
/// When a response reached us, this names the HTTP status, error code,
/// message, and request id off it; otherwise (a transport, timeout, or
/// construction failure with no response) it preserves the SDK error's own
/// message as the source so detail like a DNS or connection failure survives.
pub(super) fn s3_operation_error<E>(
    operation: &str,
    location: &str,
    target: &str,
    err: SdkError<E>,
) -> anyhow::Error
where
    E: ProvideErrorMetadata + std::error::Error + Send + Sync + 'static,
{
    if let Some(response) = err.raw_response() {
        let status = response.status().as_u16();
        let request_id = response
            .headers()
            .get("x-amz-request-id")
            .or_else(|| response.headers().get("cf-ray"))
            .unwrap_or("none");
        anyhow::anyhow!(
            "S3 {operation} for {location} against {target} failed: HTTP status {status}, \
             error code {code}, message {message:?}, request id {request_id}",
            code = err.code().unwrap_or("none"),
            message = err.message().unwrap_or("none"),
        )
    } else {
        anyhow::Error::new(err).context(format!("S3 {operation} for {location} against {target}"))
    }
}
