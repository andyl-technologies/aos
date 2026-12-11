//! AWS SDK transport for Crucible's S3-compatible immutable-store leaf.
//!
//! [`AwsSdkS3Client`] owns a bounded command queue and a dedicated Tokio
//! runtime. This keeps the synchronous, streaming `crucible-store` contract free
//! of credential and runtime policy while reusing one configured SDK client.
//! Callers should invoke the synchronous CAS surface from their admitted
//! blocking worker pool so a read does not park an async reactor thread.
//!
//! Module map: the crate root owns client configuration and command submission;
//! `client_ops` implements the `crucible-store` S3 traits; `worker` owns the
//! dedicated Tokio runtime, bounded command queue, and SDK dispatch; `decode`
//! owns response decoding and error classification; `deadline` and `download`
//! own absolute operation-deadline accounting and streamed download readers.

#![forbid(unsafe_code)]

use std::mem;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use aws_sdk_s3::error::{ProvideErrorMetadata, SdkError};
use aws_sdk_s3::primitives::ByteStream;
use crucible_store::content_store::{
    ContentId, MAX_S3_MULTIPART_LIST_ITEMS, MAX_S3_OBJECT_LIST_ITEMS, StoreError,
    StoreS3BlobAdminClient, StoreS3Client, StoreS3ConditionalDeleteOutcome,
    StoreS3ConditionalPutOutcome, StoreS3ConditionalWriteOutcome, StoreS3EndpointId,
    StoreS3MultipartListCursor, StoreS3MultipartListPage, StoreS3MultipartUpload,
    StoreS3MultipartUploadRecord, StoreS3ObjectDownload, StoreS3ObjectListCursor,
    StoreS3ObjectListPage, StoreS3ObjectScan, StoreS3ObjectVersion, StoreS3StrongCasClient,
    StoreS3UploadedPart, StoreS3VersionedObject, StoreS3VersionedObjectMetadata,
};

mod client_ops;
mod deadline;
mod decode;
mod download;
mod worker;

#[cfg(test)]
mod tests;

use deadline::OperationalDeadline;
use download::{ChannelReader, DownloadChunk, send_download_chunk};
use worker::{Command, CommandBudget, QueuedCommand, Worker, run_worker};

const MAX_COMMAND_QUEUE: usize = 1_024;
const MAX_IN_FLIGHT_OPERATIONS: usize = 64;
const MIN_RETAINED_COMMAND_BYTES: u64 = 128 * 1024 * 1024;
const MAX_RETAINED_COMMAND_BYTES: u64 = 1024 * 1024 * 1024;
const DOWNLOAD_CHANNEL_CHUNKS: usize = 2;
const DOWNLOAD_CHUNK_BYTES: usize = 64 * 1024;
const MAX_BUCKET_REQUEST_BYTES: usize = 63;
const MAX_OBJECT_KEY_BYTES: usize = 1_024;
const MAX_MULTIPART_PART_BYTES: usize = 64 * 1024 * 1024;
const MAX_MULTIPART_PARTS: usize = 10_000;
const MAX_STRONG_CAS_OBJECT_BYTES: usize = 4 * 1024;
const RUNTIME_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);
const MIN_OPERATION_TIMEOUT: Duration = Duration::from_millis(100);
const MAX_OPERATION_TIMEOUT: Duration = Duration::from_secs(60 * 60);

/// Bounded queue, concurrency, and deadline policy for one AWS SDK worker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AwsSdkS3ClientConfig {
    maximum_queued_commands: usize,
    maximum_in_flight_operations: usize,
    maximum_retained_command_bytes: u64,
    operation_timeout: Duration,
}

impl AwsSdkS3ClientConfig {
    /// Validates the worker queue, active-operation, and deadline bounds.
    ///
    /// The deadline covers queue admission, the SDK request, and any streamed
    /// response body. A full queue is rejected immediately rather than waiting
    /// behind unrelated object operations.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidComposition`] when the queue is empty or
    /// larger than 1,024 commands, the active-operation limit is empty or
    /// larger than 64, the aggregate retained-command budget is outside 128
    /// MiB through 1 GiB inclusive, or the timeout is outside 100 ms through
    /// one hour inclusive.
    pub fn new(
        maximum_queued_commands: usize,
        maximum_in_flight_operations: usize,
        maximum_retained_command_bytes: u64,
        operation_timeout: Duration,
    ) -> Result<Self, StoreError> {
        if maximum_queued_commands == 0
            || maximum_queued_commands > MAX_COMMAND_QUEUE
            || maximum_in_flight_operations == 0
            || maximum_in_flight_operations > MAX_IN_FLIGHT_OPERATIONS
            || !(MIN_RETAINED_COMMAND_BYTES..=MAX_RETAINED_COMMAND_BYTES)
                .contains(&maximum_retained_command_bytes)
            || !(MIN_OPERATION_TIMEOUT..=MAX_OPERATION_TIMEOUT).contains(&operation_timeout)
        {
            return Err(StoreError::InvalidComposition {
                reason: "S3 SDK worker bounds are invalid",
            });
        }
        Ok(Self {
            maximum_queued_commands,
            maximum_in_flight_operations,
            maximum_retained_command_bytes,
            operation_timeout,
        })
    }

    /// Returns the maximum number of admitted commands waiting for execution.
    #[must_use]
    pub const fn maximum_queued_commands(self) -> usize {
        self.maximum_queued_commands
    }

    /// Returns the maximum number of concurrently active SDK operations.
    #[must_use]
    pub const fn maximum_in_flight_operations(self) -> usize {
        self.maximum_in_flight_operations
    }

    /// Returns the aggregate byte ceiling for queued and active commands.
    #[must_use]
    pub const fn maximum_retained_command_bytes(self) -> u64 {
        self.maximum_retained_command_bytes
    }

    /// Returns the absolute deadline applied to each command.
    #[must_use]
    pub const fn operation_timeout(self) -> Duration {
        self.operation_timeout
    }
}

/// Bounded synchronous adapter over one configured AWS SDK S3 client.
pub struct AwsSdkS3Client {
    endpoint: StoreS3EndpointId,
    operation_timeout: Duration,
    worker: Arc<Worker>,
}

/// Explicit strong-CAS/listing view of one configured AWS SDK client.
///
/// Construction is an operator assertion that the exact configured service
/// has passed the deployment's strong-CAS service conformance procedure and
/// that no writer outside the admitted single daemon mutates the selected
/// namespace. Use as committed-object administration additionally requires
/// the selected bucket to be unversioned, with no retained delete markers or
/// noncurrent versions, so current-key listing and deletion account for all
/// retained object bytes. The
/// ordinary [`AwsSdkS3Client`] remains usable for immutable objects without
/// making these stronger assertions.
pub struct AwsSdkS3StrongCasClient {
    client: Arc<AwsSdkS3Client>,
}

impl AwsSdkS3StrongCasClient {
    /// Admits a configured SDK client after external service conformance.
    ///
    /// This constructor performs no remote mutation. Callers MUST first run the
    /// exact deployment service through its strong-CAS conformance procedure;
    /// compatible endpoints without that evidence are not admissible.
    #[must_use]
    pub const fn from_conformant_service(client: Arc<AwsSdkS3Client>) -> Self {
        Self { client }
    }
}

impl AwsSdkS3Client {
    /// Starts one dedicated SDK worker for an already configured client.
    ///
    /// `client` may target AWS S3 or a compatible endpoint such as MinIO. Its
    /// credentials, region, endpoint URL, path-style policy, retries, and HTTP
    /// deadlines are operational configuration and are deliberately absent
    /// from canonical store-graph bytes; `endpoint` is their non-secret exact
    /// policy identity.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Unavailable`] when the worker/runtime cannot start
    /// within the configured operation deadline.
    pub fn start(
        endpoint: StoreS3EndpointId,
        client: aws_sdk_s3::Client,
        config: AwsSdkS3ClientConfig,
    ) -> Result<Self, StoreError> {
        let (commands, receiver) = mpsc::sync_channel(config.maximum_queued_commands());
        let (started, startup) = mpsc::sync_channel(1);
        let thread = thread::Builder::new()
            .name("crucible-s3-sdk".to_string())
            .spawn(move || {
                run_worker(
                    client,
                    receiver,
                    config.maximum_in_flight_operations(),
                    started,
                );
            })
            .map_err(|_| StoreError::Unavailable)?;
        startup
            .recv_timeout(config.operation_timeout())
            .map_err(|_| StoreError::Unavailable)??;
        Ok(Self {
            endpoint,
            operation_timeout: config.operation_timeout(),
            worker: Arc::new(Worker {
                commands: Mutex::new(Some(commands)),
                thread: Mutex::new(Some(thread)),
                budget: Arc::new(CommandBudget::new(config.maximum_retained_command_bytes())),
            }),
        })
    }

    fn call<T>(
        &self,
        dynamic_retained_bytes: u64,
        build: impl FnOnce(SyncSender<Result<T, StoreError>>) -> Command,
    ) -> Result<T, StoreError> {
        let deadline =
            OperationalDeadline::after(self.operation_timeout).ok_or(StoreError::Unavailable)?;
        self.call_at(deadline, dynamic_retained_bytes, build)
    }

    fn call_at<T>(
        &self,
        deadline: OperationalDeadline,
        dynamic_retained_bytes: u64,
        build: impl FnOnce(SyncSender<Result<T, StoreError>>) -> Command,
    ) -> Result<T, StoreError> {
        if deadline.remaining().is_zero() {
            return Err(StoreError::Unavailable);
        }
        let (response, result) = mpsc::sync_channel(1);
        let retained_bytes = u64::try_from(mem::size_of::<Command>())
            .map_err(|_| StoreError::Quota)?
            .checked_add(dynamic_retained_bytes)
            .ok_or(StoreError::Quota)?;
        let budget = self.worker.budget.reserve(retained_bytes)?;
        let command = build(response);
        if command.retained_bytes()? != retained_bytes {
            return Err(StoreError::Incompatible);
        }
        let commands = self
            .worker
            .commands
            .lock()
            .map_err(|_| StoreError::Poisoned {
                operation: "lock-S3-SDK-command-sender",
            })?;
        commands
            .as_ref()
            .ok_or(StoreError::Unavailable)?
            .try_send(QueuedCommand {
                deadline,
                command,
                _budget: budget,
            })
            .map_err(|_| StoreError::Unavailable)?;
        drop(commands);
        let remaining = deadline.remaining();
        result
            .recv_timeout(remaining)
            .map_err(|_| StoreError::Unavailable)?
    }
}

fn request_location(bucket: &str, key: &str) -> Result<(String, String), StoreError> {
    if bucket.is_empty()
        || bucket.len() > MAX_BUCKET_REQUEST_BYTES
        || key.is_empty()
        || key.len() > MAX_OBJECT_KEY_BYTES
    {
        return Err(StoreError::Incompatible);
    }
    Ok((bucket.to_string(), key.to_string()))
}

fn retained_lengths(lengths: &[usize]) -> Result<u64, StoreError> {
    lengths.iter().try_fold(0_u64, |total, length| {
        total
            .checked_add(u64::try_from(*length).map_err(|_| StoreError::Quota)?)
            .ok_or(StoreError::Quota)
    })
}
