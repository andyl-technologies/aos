//! Unit tests for AWS SDK S3 client bounds, decoding, and worker dispatch.

// crucible-lint: allow clippy-disallowed-method -- timeout tests measure bounded host responsiveness and never feed elapsed time into modeled state.
#![allow(clippy::disallowed_methods)]
// crucible-lint: allow panic-shortcut -- unit fixtures use panic shortcuts for exact failure localization.
#![allow(clippy::expect_used)]

use super::decode::*;
use super::worker::*;
use super::*;
use std::io::Read;
use std::time::Instant;

fn endpoint() -> StoreS3EndpointId {
    StoreS3EndpointId::new("tests/minio").expect("endpoint")
}

#[test]
fn worker_configuration_bounds_are_exact() {
    assert!(
        AwsSdkS3ClientConfig::new(0, 1, MIN_RETAINED_COMMAND_BYTES, MIN_OPERATION_TIMEOUT).is_err()
    );
    assert!(
        AwsSdkS3ClientConfig::new(
            MAX_COMMAND_QUEUE + 1,
            1,
            MIN_RETAINED_COMMAND_BYTES,
            MIN_OPERATION_TIMEOUT
        )
        .is_err()
    );
    assert!(
        AwsSdkS3ClientConfig::new(1, 0, MIN_RETAINED_COMMAND_BYTES, MIN_OPERATION_TIMEOUT).is_err()
    );
    assert!(
        AwsSdkS3ClientConfig::new(
            1,
            MAX_IN_FLIGHT_OPERATIONS + 1,
            MIN_RETAINED_COMMAND_BYTES,
            MIN_OPERATION_TIMEOUT
        )
        .is_err()
    );
    assert!(
        AwsSdkS3ClientConfig::new(1, 1, MIN_RETAINED_COMMAND_BYTES - 1, MIN_OPERATION_TIMEOUT)
            .is_err()
    );
    assert!(
        AwsSdkS3ClientConfig::new(1, 1, MAX_RETAINED_COMMAND_BYTES + 1, MIN_OPERATION_TIMEOUT)
            .is_err()
    );
    assert!(
        AwsSdkS3ClientConfig::new(
            1,
            1,
            MIN_RETAINED_COMMAND_BYTES,
            MIN_OPERATION_TIMEOUT - Duration::from_nanos(1)
        )
        .is_err()
    );
    assert!(
        AwsSdkS3ClientConfig::new(
            1,
            1,
            MIN_RETAINED_COMMAND_BYTES,
            MAX_OPERATION_TIMEOUT + Duration::from_nanos(1)
        )
        .is_err()
    );

    let minimum =
        AwsSdkS3ClientConfig::new(1, 1, MIN_RETAINED_COMMAND_BYTES, MIN_OPERATION_TIMEOUT)
            .expect("minimum");
    let maximum = AwsSdkS3ClientConfig::new(
        MAX_COMMAND_QUEUE,
        MAX_IN_FLIGHT_OPERATIONS,
        MAX_RETAINED_COMMAND_BYTES,
        MAX_OPERATION_TIMEOUT,
    )
    .expect("maximum");
    assert_eq!(minimum.maximum_queued_commands(), 1);
    assert_eq!(minimum.maximum_in_flight_operations(), 1);
    assert_eq!(
        minimum.maximum_retained_command_bytes(),
        MIN_RETAINED_COMMAND_BYTES
    );
    assert_eq!(minimum.operation_timeout(), MIN_OPERATION_TIMEOUT);
    assert_eq!(maximum.maximum_queued_commands(), MAX_COMMAND_QUEUE);
    assert_eq!(
        maximum.maximum_in_flight_operations(),
        MAX_IN_FLIGHT_OPERATIONS
    );
    assert_eq!(
        maximum.maximum_retained_command_bytes(),
        MAX_RETAINED_COMMAND_BYTES
    );
    assert_eq!(maximum.operation_timeout(), MAX_OPERATION_TIMEOUT);
}

#[test]
fn synchronous_call_has_one_absolute_deadline() {
    let (commands, receiver) = mpsc::sync_channel(1);
    let thread = thread::spawn(move || {
        let _command = receiver.recv().expect("one command");
        thread::sleep(Duration::from_millis(250));
    });
    let client = AwsSdkS3Client {
        endpoint: endpoint(),
        operation_timeout: MIN_OPERATION_TIMEOUT,
        worker: Arc::new(Worker {
            commands: Mutex::new(Some(commands)),
            thread: Mutex::new(Some(thread)),
            budget: Arc::new(CommandBudget::new(MIN_RETAINED_COMMAND_BYTES)),
        }),
    };

    let started = Instant::now();
    assert!(matches!(
        client.head_object("bucket", "objects/key"),
        Err(StoreError::Unavailable)
    ));
    assert!(started.elapsed() < Duration::from_millis(225));
}

#[test]
fn ref_scan_pages_share_one_absolute_deadline() {
    let (commands, receiver) = mpsc::sync_channel::<QueuedCommand>(2);
    let thread = thread::spawn(move || {
        let first = receiver.recv().expect("first list command");
        thread::sleep(Duration::from_millis(150));
        match first.command {
            Command::ListSmallObjects {
                after, response, ..
            } => {
                let next = StoreS3ObjectListCursor::new("next-page").expect("cursor");
                let page = StoreS3ObjectListPage::new(
                    vec!["tenant/refs/a".to_string()],
                    Some(next),
                    after.as_ref(),
                    1,
                )
                .expect("first page");
                let _ = response.send(Ok(page));
            }
            _ => panic!("unexpected first command"),
        }

        let second = receiver.recv().expect("second list command");
        thread::sleep(Duration::from_millis(500));
        match second.command {
            Command::ListSmallObjects {
                after, response, ..
            } => {
                let page = StoreS3ObjectListPage::new(Vec::new(), None, after.as_ref(), 1)
                    .expect("EOF page");
                let _ = response.send(Ok(page));
            }
            _ => panic!("unexpected second command"),
        }
    });
    let client = Arc::new(AwsSdkS3Client {
        endpoint: endpoint(),
        operation_timeout: Duration::from_millis(200),
        worker: Arc::new(Worker {
            commands: Mutex::new(Some(commands)),
            thread: Mutex::new(Some(thread)),
            budget: Arc::new(CommandBudget::new(MIN_RETAINED_COMMAND_BYTES)),
        }),
    });
    let strong = AwsSdkS3StrongCasClient::from_conformant_service(client);
    let started = Instant::now();
    let mut scan = strong
        .begin_small_object_scan("bucket", "tenant/refs/")
        .expect("scan session");
    scan.next_page(1).expect("first page before deadline");
    assert!(matches!(scan.next_page(1), Err(StoreError::Unavailable)));
    assert!(started.elapsed() < Duration::from_millis(300));
}

#[test]
fn committed_inventory_metadata_shares_the_scan_deadline() {
    let (commands, receiver) = mpsc::sync_channel::<QueuedCommand>(2);
    let thread = thread::spawn(move || {
        let list = receiver.recv().expect("list command");
        thread::sleep(Duration::from_millis(150));
        match list.command {
            Command::ListSmallObjects {
                after, response, ..
            } => {
                let page = StoreS3ObjectListPage::new(
                    vec!["tenant/objects/object".to_string()],
                    None,
                    after.as_ref(),
                    1,
                )
                .expect("object page");
                let _ = response.send(Ok(page));
            }
            _ => panic!("unexpected list command"),
        }

        let metadata = receiver.recv().expect("metadata command");
        thread::sleep(Duration::from_millis(500));
        match metadata.command {
            Command::HeadVersioned { response, .. } => {
                let _ = response.send(Ok(Some(StoreS3VersionedObjectMetadata::new(
                    6,
                    StoreS3ObjectVersion::new("etag").expect("version"),
                ))));
            }
            _ => panic!("unexpected metadata command"),
        }
    });
    let client = Arc::new(AwsSdkS3Client {
        endpoint: endpoint(),
        operation_timeout: Duration::from_millis(200),
        worker: Arc::new(Worker {
            commands: Mutex::new(Some(commands)),
            thread: Mutex::new(Some(thread)),
            budget: Arc::new(CommandBudget::new(MIN_RETAINED_COMMAND_BYTES)),
        }),
    });
    let strong = AwsSdkS3StrongCasClient::from_conformant_service(client);
    let started = Instant::now();
    let mut scan = strong
        .begin_small_object_scan("bucket", "tenant/objects/")
        .expect("scan session");
    scan.next_page(1).expect("object page before deadline");
    assert!(matches!(
        scan.head_versioned_object("tenant/objects/object"),
        Err(StoreError::Unavailable)
    ));
    assert!(started.elapsed() < Duration::from_millis(300));
}

#[test]
fn command_byte_budget_is_shared_and_released() {
    let budget = Arc::new(CommandBudget::new(10));
    let first = budget.reserve(7).expect("first reservation");
    assert!(matches!(budget.reserve(4), Err(StoreError::Quota)));
    let second = budget.reserve(3).expect("remaining reservation");
    drop(first);
    let replacement = budget.reserve(7).expect("released reservation");
    drop((second, replacement));
    assert_eq!(budget.retained.load(Ordering::Acquire), 0);
}

#[test]
fn queue_bounds_and_channel_reader_are_exact() {
    let (sender, receiver) = mpsc::sync_channel(2);
    assert!(sender.send(DownloadChunk::Bytes(vec![1, 2])).is_ok());
    assert!(sender.send(DownloadChunk::Bytes(vec![3])).is_ok());
    drop(sender);
    let mut reader = ChannelReader::new(receiver);
    let mut bytes = Vec::new();
    assert!(reader.read_to_end(&mut bytes).is_err());
    assert_eq!(bytes, vec![1, 2, 3]);
}

#[test]
fn canonical_content_key_recovers_the_logical_id() {
    let id = ContentId::for_bytes(
        crucible_store::content_store::ObjectKind::Trace,
        1,
        b"S3 key",
    );
    assert_eq!(key_content_id(&format!("prefix/objects/{id}")), Some(id));
    assert_eq!(key_content_id("prefix/objects/not-an-id"), None);
    assert!(request_location("", "objects/key").is_err());
    assert!(request_location("bucket", "").is_err());
    assert!(request_location("bucket", &"x".repeat(MAX_OBJECT_KEY_BYTES + 1)).is_err());
}

#[test]
fn multipart_listing_requires_exact_bounded_pagination() {
    let upload = aws_sdk_s3::types::MultipartUpload::builder()
        .key("tenant/objects/a")
        .upload_id("upload-a")
        .build();
    let output =
        aws_sdk_s3::operation::list_multipart_uploads::ListMultipartUploadsOutput::builder()
            .bucket("bucket")
            .prefix("tenant/objects/")
            .max_uploads(1)
            .is_truncated(true)
            .next_key_marker("tenant/objects/a")
            .next_upload_id_marker("upload-a")
            .uploads(upload)
            .build();
    let page = decode_multipart_list_page("bucket", "tenant/objects/", None, 1, &output)
        .expect("exact multipart page");
    assert_eq!(page.uploads().len(), 1);
    assert_eq!(
        page.next().expect("continuation").key_marker(),
        "tenant/objects/a"
    );

    let malformed =
        aws_sdk_s3::operation::list_multipart_uploads::ListMultipartUploadsOutput::builder()
            .bucket("bucket")
            .prefix("tenant/objects/")
            .max_uploads(1)
            .is_truncated(true)
            .uploads(
                aws_sdk_s3::types::MultipartUpload::builder()
                    .key("tenant/objects/a")
                    .upload_id("upload-a")
                    .build(),
            )
            .build();
    assert!(matches!(
        decode_multipart_list_page("bucket", "tenant/objects/", None, 1, &malformed),
        Err(StoreError::Incompatible)
    ));
}

#[test]
fn small_versioned_reads_and_list_pages_are_strictly_bounded() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("test runtime");
    let object = aws_sdk_s3::operation::get_object::GetObjectOutput::builder()
        .content_length(3)
        .e_tag("etag-1")
        .body(ByteStream::from_static(b"ref"))
        .build();
    let decoded = runtime
        .block_on(decode_small_versioned_object(object, 4))
        .expect("bounded versioned object");
    assert_eq!(decoded.bytes(), b"ref");
    assert_eq!(decoded.version().as_str(), "etag-1");

    let metadata = aws_sdk_s3::operation::head_object::HeadObjectOutput::builder()
        .content_length(3)
        .e_tag("etag-1")
        .build();
    let metadata = decode_versioned_metadata(&metadata).expect("versioned metadata");
    assert_eq!(metadata.logical_length(), 3);
    assert_eq!(metadata.version().as_str(), "etag-1");
    let missing_version = aws_sdk_s3::operation::head_object::HeadObjectOutput::builder()
        .content_length(3)
        .build();
    assert!(matches!(
        decode_versioned_metadata(&missing_version),
        Err(StoreError::Incompatible)
    ));

    let listed = aws_sdk_s3::types::Object::builder()
        .key("tenant/refs/abc")
        .build();
    let output = aws_sdk_s3::operation::list_objects_v2::ListObjectsV2Output::builder()
        .name("bucket")
        .prefix("tenant/refs/")
        .max_keys(1)
        .key_count(1)
        .is_truncated(true)
        .next_continuation_token("next-page")
        .contents(listed)
        .build();
    let page = decode_small_object_list_page("bucket", "tenant/refs/", None, 1, &output)
        .expect("strict object page");
    assert_eq!(page.keys(), &["tenant/refs/abc".to_string()]);
    assert_eq!(page.next().expect("continuation").as_str(), "next-page");

    let malformed = aws_sdk_s3::operation::list_objects_v2::ListObjectsV2Output::builder()
        .name("bucket")
        .prefix("tenant/refs/")
        .max_keys(1)
        .key_count(0)
        .is_truncated(true)
        .next_continuation_token("next-page")
        .build();
    assert!(matches!(
        decode_small_object_list_page("bucket", "tenant/refs/", None, 1, &malformed),
        Err(StoreError::Incompatible)
    ));
}
