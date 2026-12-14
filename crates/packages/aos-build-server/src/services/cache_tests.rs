//! Unit tests for the ConnectRPC [`CacheServiceImpl`] handlers.

use std::sync::atomic::{AtomicUsize, Ordering};

use axum::http::{HeaderMap, HeaderValue, header};
use connectrpc::{RequestContext, StreamMessage};
use futures_util::stream;

use super::*;
use crate::auth;
use crate::build::BuildManager;
use crate::config::ServerConfig;
use crate::drain::DrainState;
use crate::sign::NarInfoSigner;
use crate::store::NixStore;
use crate::tokens::TokenStore;
use crate::views::ViewManager;

fn test_service(maximum_bytes: u64) -> (tempfile::TempDir, CacheServiceImpl, RequestContext) {
    test_service_with(maximum_bytes, |_| {})
}

fn test_service_with(
    maximum_bytes: u64,
    configure: impl FnOnce(&mut ServerConfig),
) -> (tempfile::TempDir, CacheServiceImpl, RequestContext) {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().to_path_buf();
    let database = root.join("store.sqlite");
    drop(rusqlite::Connection::open(&database).unwrap());

    let mut config = ServerConfig::default();
    config.uploads.max_bytes = maximum_bytes;
    config.uploads.max_chunk_bytes = maximum_bytes;
    configure(&mut config);
    let tokens = TokenStore::open(&root.join("tokens.sqlite")).unwrap();
    let (_, record) = tokens
        .create_token(&["default".into()], &["build".into()], None, None, None)
        .unwrap();
    let access_token = auth::create_access_token(&[42; 32], &record, 3600).unwrap();
    let state = Arc::new(AppState {
        store: NixStore::open(&database).unwrap(),
        views: ViewManager::new(root.clone(), config.views.clone()).unwrap(),
        nar_materialization_admission: Arc::new(Semaphore::new(
            config.compression.max_concurrent_materializations,
        )),
        config,
        store_dir: root.join("store").display().to_string(),
        jwt_secret: vec![42; 32],
        tokens,
        build_mgr: Arc::new(BuildManager::new()),
        drain: Arc::new(DrainState::new()),
        signer: NarInfoSigner::load(None).unwrap(),
    });
    let service = CacheServiceImpl::new(state);

    let mut headers = HeaderMap::new();
    headers.insert(
        header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {access_token}")).unwrap(),
    );
    (directory, service, RequestContext::new(headers))
}

#[tokio::test]
async fn unauthenticated_upload_does_not_poll_the_payload_stream() {
    let (_directory, service, _) = test_service(8);
    let polls = Arc::new(AtomicUsize::new(0));
    let observed_polls = Arc::clone(&polls);
    let requests = stream::poll_fn(move |_| {
        observed_polls.fetch_add(1, Ordering::SeqCst);
        std::task::Poll::Ready(None)
    });

    let error =
        match CacheService::upload(&service, RequestContext::default(), Box::pin(requests)).await {
            Ok(_) => panic!("unauthenticated upload was accepted"),
            Err(error) => error,
        };

    assert_eq!(error.code, ErrorCode::Unauthenticated);
    assert_eq!(polls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn upload_stops_when_aggregate_limit_is_crossed() {
    let (_directory, service, context) = test_service(5);
    let messages = [
        UploadChunk {
            view: "default".into(),
            store_hash: "hash".into(),
            data: vec![1; 3],
            offset: 0,
            is_final: false,
            ..Default::default()
        },
        UploadChunk {
            view: "default".into(),
            store_hash: "hash".into(),
            data: vec![2; 3],
            offset: 3,
            is_final: true,
            ..Default::default()
        },
    ];
    let requests = stream::iter(
        messages
            .into_iter()
            .map(|message| Ok(StreamMessage::from_message(&message))),
    );

    let error = match CacheService::upload(&service, context, Box::pin(requests)).await {
        Ok(_) => panic!("oversized upload was accepted"),
        Err(error) => error,
    };

    assert_eq!(error.code, ErrorCode::ResourceExhausted);
    assert!(error.to_string().contains("5 byte limit"), "{error}");
    let spool_directory = service.state.views.root().join("uploads/rpc");
    assert_eq!(std::fs::read_dir(spool_directory).unwrap().count(), 0);
}

#[tokio::test]
async fn upload_stops_when_a_chunk_limit_is_crossed() {
    let (_directory, service, context) = test_service_with(8, |config| {
        config.uploads.max_chunk_bytes = 2;
    });
    let message = UploadChunk {
        view: "default".into(),
        store_hash: "hash".into(),
        data: vec![1; 3],
        offset: 0,
        is_final: true,
        ..Default::default()
    };
    let requests = stream::iter([Ok(StreamMessage::from_message(&message))]);

    let error = match CacheService::upload(&service, context, Box::pin(requests)).await {
        Ok(_) => panic!("upload with an oversized chunk was accepted"),
        Err(error) => error,
    };

    assert_eq!(error.code, ErrorCode::ResourceExhausted);
    assert!(error.to_string().contains("2 byte limit"), "{error}");
}

#[tokio::test]
async fn upload_observes_the_view_path_quota_before_spooling() {
    let (_directory, service, context) = test_service_with(8, |config| {
        config.views[0].max_paths = Some(0);
    });
    let message = UploadChunk {
        view: "default".into(),
        store_hash: "hash".into(),
        data: vec![1],
        offset: 0,
        is_final: true,
        ..Default::default()
    };
    let requests = stream::iter([Ok(StreamMessage::from_message(&message))]);

    let error = match CacheService::upload(&service, context, Box::pin(requests)).await {
        Ok(_) => panic!("upload above the view path quota was accepted"),
        Err(error) => error,
    };

    assert_eq!(error.code, ErrorCode::ResourceExhausted);
    assert!(error.to_string().contains("max is 0"), "{error}");
    assert!(!service.state.views.root().join("uploads/rpc").exists());
}

#[tokio::test]
async fn upload_rejects_a_view_change_before_import() {
    let (_directory, service, context) = test_service(16);
    let messages = [
        UploadChunk {
            view: "default".into(),
            store_hash: "hash".into(),
            data: vec![1],
            offset: 0,
            ..Default::default()
        },
        UploadChunk {
            view: "other".into(),
            store_hash: "hash".into(),
            data: vec![2],
            offset: 1,
            is_final: true,
            ..Default::default()
        },
    ];
    let requests = stream::iter(
        messages
            .into_iter()
            .map(|message| Ok(StreamMessage::from_message(&message))),
    );

    let error = match CacheService::upload(&service, context, Box::pin(requests)).await {
        Ok(_) => panic!("upload with a changed view was accepted"),
        Err(error) => error,
    };

    assert_eq!(error.code, ErrorCode::InvalidArgument);
    assert!(error.to_string().contains("identity changed"), "{error}");
}

#[tokio::test]
async fn upload_capacity_is_checked_before_polling_the_stream() {
    let (_directory, service, context) = test_service(8);
    let permit_count = service.state.config.uploads.max_concurrent as u32;
    let _held = Arc::clone(&service.upload_admission)
        .acquire_many_owned(permit_count)
        .await
        .unwrap();
    let polls = Arc::new(AtomicUsize::new(0));
    let observed_polls = Arc::clone(&polls);
    let requests = stream::poll_fn(move |_| {
        observed_polls.fetch_add(1, Ordering::SeqCst);
        std::task::Poll::Ready(None)
    });

    let error = match CacheService::upload(&service, context, Box::pin(requests)).await {
        Ok(_) => panic!("upload above concurrent capacity was accepted"),
        Err(error) => error,
    };

    assert_eq!(error.code, ErrorCode::ResourceExhausted);
    assert_eq!(polls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn upload_honors_the_request_deadline() {
    let (_directory, service, context) = test_service(8);
    let context = context.with_deadline(Some(
        Instant::now()
            .checked_add(Duration::from_millis(10))
            .unwrap(),
    ));
    let requests = stream::pending();

    let error = match CacheService::upload(&service, context, Box::pin(requests)).await {
        Ok(_) => panic!("upload outlived its request deadline"),
        Err(error) => error,
    };

    assert_eq!(error.code, ErrorCode::DeadlineExceeded);
}

#[tokio::test]
async fn unauthenticated_pack_upload_does_not_poll_the_payload_stream() {
    let (_directory, service, _) = test_service(8);
    let polls = Arc::new(AtomicUsize::new(0));
    let observed_polls = Arc::clone(&polls);
    let requests = stream::poll_fn(move |_| {
        observed_polls.fetch_add(1, Ordering::SeqCst);
        std::task::Poll::Ready(None)
    });

    let error =
        match CacheService::upload_pack(&service, RequestContext::default(), Box::pin(requests))
            .await
        {
            Ok(_) => panic!("unauthenticated pack upload was accepted"),
            Err(error) => error,
        };

    assert_eq!(error.code, ErrorCode::Unauthenticated);
    assert_eq!(polls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn pack_upload_stops_when_aggregate_limit_is_crossed() {
    let (_directory, service, context) = test_service(5);
    let messages = [
        PackChunk {
            view: "default".into(),
            data: vec![1; 3],
            ..Default::default()
        },
        PackChunk {
            view: "default".into(),
            data: vec![2; 3],
            is_final: true,
            ..Default::default()
        },
    ];
    let requests = stream::iter(
        messages
            .into_iter()
            .map(|message| Ok(StreamMessage::from_message(&message))),
    );

    let error = match CacheService::upload_pack(&service, context, Box::pin(requests)).await {
        Ok(_) => panic!("oversized pack upload was accepted"),
        Err(error) => error,
    };

    assert_eq!(error.code, ErrorCode::ResourceExhausted);
    assert!(error.to_string().contains("5 byte limit"), "{error}");
    let spool_directory = service.state.views.root().join("uploads/rpc");
    assert_eq!(std::fs::read_dir(spool_directory).unwrap().count(), 0);
}

#[tokio::test]
async fn pack_upload_rejects_a_view_change_before_import() {
    let (_directory, service, context) = test_service(8);
    let messages = [
        PackChunk {
            view: "default".into(),
            data: vec![1],
            ..Default::default()
        },
        PackChunk {
            view: "other".into(),
            data: vec![2],
            is_final: true,
            ..Default::default()
        },
    ];
    let requests = stream::iter(
        messages
            .into_iter()
            .map(|message| Ok(StreamMessage::from_message(&message))),
    );

    let error = match CacheService::upload_pack(&service, context, Box::pin(requests)).await {
        Ok(_) => panic!("pack upload with a changed view was accepted"),
        Err(error) => error,
    };

    assert_eq!(error.code, ErrorCode::InvalidArgument);
    assert!(error.to_string().contains("view changed"), "{error}");
}

#[test]
fn rpc_nar_filenames_require_a_canonical_store_hash() {
    let valid_hash = "0123456789abcdfghijklmnpqrsvwxyz";
    assert_eq!(
        ops::parse_nar_filename(&format!("{valid_hash}-sha256-deadbeef"))
            .unwrap()
            .as_str(),
        valid_hash
    );

    for filename in [
        "../00000000000000000000000000000000",
        "/00000000000000000000000000000000",
        "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee-sha256-deadbeef",
    ] {
        assert!(
            ops::parse_nar_filename(filename).is_err(),
            "accepted {filename:?}"
        );
    }
}

#[test]
fn narinfo_proto_preserves_download_metadata() {
    let structured = CoreNarInfo {
        store_path: "/nix/store/abc123-tool-1.0".into(),
        url: "nar/abc123-sha256-deadbeef.nar.zst".into(),
        compression: "zstd".into(),
        file_hash: Some("sha256:feedface".into()),
        file_size: Some(42),
        nar_hash: "sha256:deadbeef".into(),
        nar_size: 24,
        references: vec!["dep456-lib-1.0".into()],
        deriver: Some("drv789-tool.drv".into()),
        signatures: vec!["cache.example:signature".into()],
    };

    let proto = core_narinfo_to_proto(structured);

    assert_eq!(proto.store_path, "/nix/store/abc123-tool-1.0");
    assert_eq!(proto.url, "nar/abc123-sha256-deadbeef.nar.zst");
    assert_eq!(proto.compression, "zstd");
    assert_eq!(proto.file_hash, "sha256:feedface");
    assert_eq!(proto.file_size, 42);
    assert_eq!(proto.nar_hash, "sha256:deadbeef");
    assert_eq!(proto.nar_size, 24);
    assert_eq!(proto.references, vec!["dep456-lib-1.0"]);
    assert_eq!(proto.deriver, "drv789-tool.drv");
    assert_eq!(proto.signatures, vec!["cache.example:signature"]);
}

#[tokio::test]
async fn download_rejects_non_zero_offset_with_unimplemented() {
    use buffa::Message as _;
    use buffa::view::MessageView as _;

    let (_directory, service, ctx) = test_service_with(1024, |cfg| {
        cfg.views[0].anonymous_read = true;
    });
    let req = DownloadRequest {
        view: "default".into(),
        filename: "0123456789abcdfghijklmnpqrsvwxyz.nar".into(),
        offset: 64,
        ..Default::default()
    };
    let body = axum::body::Bytes::from(req.encode_to_vec());
    let view = <DownloadRequest as buffa::HasMessageView>::View::decode_view(&body).unwrap();
    let err = match CacheService::download(
        &service,
        ctx,
        ServiceRequest::<DownloadRequest>::from_parts(&view, &body),
    )
    .await
    {
        Ok(_) => panic!("non-zero offset download must be rejected"),
        Err(err) => err,
    };
    assert_eq!(err.code, ErrorCode::Unimplemented);
}
