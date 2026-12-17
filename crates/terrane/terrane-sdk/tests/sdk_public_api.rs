//! Public API integration tests using **only** `terrane_sdk` (zero internal
//! `terrane_*` or third-party transport/crypto crate imports).

#![cfg(all(feature = "test-support", feature = "serde"))]

use std::sync::Arc;
use std::time::Duration;

use terrane_sdk::prelude::*;
use terrane_sdk::test_support::{FaultInjector, FaultKind, FaultTarget, TestStore, TestTokenSpec};
use terrane_sdk::{
    Attenuation, CatalogVariantKind, EndorsementTarget, GrantSpec, GrantVerb, RecallRequest,
    RecallTarget, SignedEndorsement, WalEntrySpec,
};
use tokio::io::AsyncReadExt as _;

#[tokio::test]
async fn test_store_end_to_end_streaming_catalog_endorsement_recall_and_lag() {
    let Ok(store) = TestStore::new() else {
        panic!("init TestStore");
    };

    // 1. ReadOnlyClient issues ZERO write probes (only initial `STORE` key exists).
    assert_eq!(store.raw_key_count(), 1);
    let Ok(ro_client) = store.read_only_client() else {
        panic!("read_only_client");
    };
    assert_eq!(store.raw_key_count(), 1);

    let Ok(info) = ro_client.store_info().await else {
        panic!("store_info");
    };
    assert_eq!(info.catalog_id, store.catalog_id());

    // 2. ReadWrite Client runs createOnly probe and streams multi-chunk + inline blobs.
    let Ok(writer_id) = WriterId::parse("sdk-writer-01") else {
        panic!("writer id");
    };
    let Ok(writer_creds) = store.issue_token(
        TestTokenSpec::new("ci-builder")
            .writer_id(writer_id.clone())
            .with_origin_claim("builder", "hydra"),
    ) else {
        panic!("issue writer token");
    };
    let Ok(client) = store.client_with_credentials(writer_creds.clone()).await else {
        panic!("connect writer client");
    };
    let public = client.public();

    // Multi-chunk deterministic payload (~600 KiB > production FastCDC min 256 KiB).
    let large_payload: Vec<u8> = (0..600_000usize)
        .map(|i| ((i.wrapping_mul(131).wrapping_add(37)) & 0xFF) as u8)
        .collect();
    let small_payload = b"tiny inline terrane blob".to_vec();

    let Ok(mut session) = public.begin_write() else {
        panic!("begin_write");
    };
    assert_eq!(session.writer_id(), &writer_id);

    let Ok(large_receipt) = session
        .put_stream(std::io::Cursor::new(large_payload.as_slice()))
        .await
    else {
        panic!("put_stream large");
    };
    assert!(large_receipt.blob_id.is_chunked());
    assert_eq!(large_receipt.size_bytes, large_payload.len() as u64);

    let Ok(small_receipt) = session.put_bytes(&small_payload).await else {
        panic!("put_bytes small");
    };
    assert!(small_receipt.blob_id.is_inline());
    assert_eq!(small_receipt.size_bytes, small_payload.len() as u64);

    let Ok(raw_chunk_id) = session
        .put_object(ObjectKind::Chunk, b"standalone object bytes")
        .await
    else {
        panic!("put_object");
    };

    let Ok(delta) = session.finish().await else {
        panic!("finish session");
    };
    assert!(!delta.packs.is_empty());

    let Ok(custom_ns) = CacheNamespace::parse("ml-artifacts") else {
        panic!("cache namespace");
    };
    let ns = custom_ns.into_namespace();

    let entries = vec![
        WalEntrySpec::live(
            ns.clone(),
            b"models/alpha".to_vec(),
            large_receipt.blob_id.digest(),
            b"meta-large".to_vec(),
        ),
        WalEntrySpec::live(
            ns.clone(),
            b"models/beta".to_vec(),
            small_receipt.blob_id.digest(),
            b"meta-small".to_vec(),
        ),
        WalEntrySpec::live(
            ns.clone(),
            b"models/gamma".to_vec(),
            raw_chunk_id,
            b"meta-raw".to_vec(),
        ),
    ];
    let Ok(pub_receipt) = public.publish_wal(&delta, &entries).await else {
        panic!("publish_wal");
    };
    assert_eq!(pub_receipt.seq, 1);
    assert_eq!(pub_receipt.writer_id, writer_id);

    // 3. Read back via ReadOnlyDomainClient: objects, has_objects, streaming, ranged, capped!
    let ro_public = ro_client.public();

    let Ok(has) = ro_public
        .has_objects(&[
            (ObjectKind::Chunk, raw_chunk_id),
            (ObjectKind::Chunk, ObjectDigest::ZERO),
        ])
        .await
    else {
        panic!("has_objects");
    };
    assert_eq!(has, vec![true, false]);

    let Ok(Some(obj)) = ro_public.get_object(ObjectKind::Chunk, raw_chunk_id).await else {
        panic!("get_object");
    };
    assert_eq!(obj.as_slice(), b"standalone object bytes");

    let Ok(mut reader) = ro_public.open_blob(large_receipt.blob_id).await else {
        panic!("open_blob large");
    };
    assert_eq!(reader.content_length(), Some(large_payload.len() as u64));
    let mut restored = Vec::new();
    assert!(reader.read_to_end(&mut restored).await.is_ok());
    assert_eq!(restored, large_payload);

    // Ranged read across multiple FastCDC chunks.
    let Ok(range_reader) = ro_public
        .open_blob_range(large_receipt.blob_id, 200_000, 350_000)
        .await
    else {
        panic!("open_blob_range");
    };
    let Ok(range_bytes) = range_reader.read_bytes(200_000).await else {
        panic!("read_bytes range");
    };
    assert_eq!(range_bytes, large_payload[200_000..=350_000]);

    // Bounded read_blob_bytes refuses oversized blobs with ErrorKind::TooLarge.
    let too_big = ro_public.read_blob_bytes(large_receipt.blob_id, 1024).await;
    assert!(matches!(too_big, Err(ref e) if e.kind() == ErrorKind::TooLarge));

    let Ok(small_read) = ro_public.read_blob_bytes(small_receipt.blob_id, 1024).await else {
        panic!("read_bytes small");
    };
    assert_eq!(small_read, small_payload);

    // 4. Catalog lookup, ?all=1 variants, and keyset-paginated prefix scan.
    let Ok(Some(entry)) = ro_public.catalog_get(&ns, b"models/alpha", None).await else {
        panic!("catalog_get");
    };
    assert_eq!(entry.metadata, b"meta-large");

    let Ok(variants) = ro_public.catalog_get_all(&ns, b"models/alpha", None).await else {
        panic!("catalog_get_all");
    };
    assert_eq!(variants.len(), 1);
    assert_eq!(variants[0].kind, CatalogVariantKind::Live);

    let Ok(page1) = ro_public
        .catalog_scan_page(&ns, b"models/", None, 2, None)
        .await
    else {
        panic!("scan page 1");
    };
    assert_eq!(page1.entries.len(), 2);
    assert_eq!(page1.entries[0].key, b"models/alpha");
    assert_eq!(page1.entries[1].key, b"models/beta");
    assert_eq!(page1.next_after.as_deref(), Some(b"models/beta".as_slice()));

    let Ok(page2) = ro_public
        .catalog_scan_page(&ns, b"models/", page1.next_after.as_deref(), 2, None)
        .await
    else {
        panic!("scan page 2");
    };
    assert_eq!(page2.entries.len(), 1);
    assert_eq!(page2.entries[0].key, b"models/gamma");
    assert!(page2.next_after.is_none());

    // 5. Endorsement submission succeeds.
    let endorser_key = SigningKey::from_bytes([0x77; 32]);
    let target = EndorsementTarget::new(
        store.catalog_id(),
        Domain::public(),
        ns.clone(),
        b"models/alpha".to_vec(),
        large_receipt.blob_id.digest(),
    );
    let Ok(endorsement) = SignedEndorsement::sign(target, "qa", "passed", None, &endorser_key)
    else {
        panic!("sign endorsement");
    };
    assert!(public.endorse(&endorsement).await.is_ok());

    // 6. Recall requires AdminCapability: non-admin token fails closed.
    assert!(matches!(
        AdminCapability::new(writer_creds.clone()),
        Err(ref e) if e.kind() == ErrorKind::Unauthorized
    ));

    let Ok(admin_creds) = store.issue_token(TestTokenSpec::new("sec-admin").admin(true)) else {
        panic!("issue admin token");
    };
    let Ok(admin_cap) = AdminCapability::new(admin_creds) else {
        panic!("admin capability");
    };
    let recall_req = RecallRequest::new(
        RecallTarget::ContentDigest(large_receipt.blob_id.digest()),
        "cve-test",
    );
    assert!(public.recall(&admin_cap, &recall_req).await.is_ok());

    // Recalled variant is immediately excluded from catalog_get and catalog_get_all!
    let Ok(after_recall) = ro_public.catalog_get(&ns, b"models/alpha", None).await else {
        panic!("catalog_get after recall");
    };
    assert!(after_recall.is_none());
    let Ok(after_recall_all) = ro_public.catalog_get_all(&ns, b"models/alpha", None).await else {
        panic!("catalog_get_all after recall");
    };
    assert!(after_recall_all.is_empty());

    // Global recall excludes `models/beta`.
    let global_recall = RecallRequest::new(
        RecallTarget::ContentDigest(small_receipt.blob_id.digest()),
        "global-revocation",
    );
    assert!(
        client
            .recall_global(&admin_cap, &global_recall)
            .await
            .is_ok()
    );
    let Ok(beta_after) = ro_public.catalog_get(&ns, b"models/beta", None).await else {
        panic!("catalog_get beta after global recall");
    };
    assert!(beta_after.is_none());

    // 7. Simulated LIST lag & advance_time work deterministically.
    // Advance past lag so seq=1 is visible in LIST, then publish seq=2 under lag=60s.
    store.advance_time(60);
    store.set_list_lag(60);
    let Ok(mut s2) = public.begin_write() else {
        panic!("begin_write 2");
    };
    let Ok(r2) = s2.put_bytes(b"lagged payload").await else {
        panic!("put_bytes lagged");
    };
    let Ok(d2) = s2.finish().await else {
        panic!("finish lagged");
    };
    let Ok(pub2) = public
        .publish_wal(
            &d2,
            &[WalEntrySpec::live(
                ns.clone(),
                b"models/lagged".to_vec(),
                r2.blob_id.digest(),
                b"lagged".to_vec(),
            )],
        )
        .await
    else {
        panic!("publish lagged");
    };
    assert_eq!(pub2.seq, 2);
    // While lag > 0 and time hasn't advanced, newly written WAL segment is hidden from LIST.
    assert!(matches!(
        ro_public.catalog_get(&ns, b"models/lagged", None).await,
        Ok(None)
    ));
    store.advance_time(60);
    assert!(matches!(
        ro_public.catalog_get(&ns, b"models/lagged", None).await,
        Ok(Some(_))
    ));
}

#[tokio::test]
async fn fault_injector_delivers_deterministic_errors_and_retry_advice() {
    let Ok(base) = TestStore::new() else {
        panic!("TestStore");
    };
    let faults = FaultInjector::new();
    faults.inject_once(
        FaultTarget::StoreInfo,
        FaultKind::Unavailable {
            retry_after: Some(Duration::from_secs(5)),
        },
    );
    faults.inject_once(FaultTarget::PublishWal, FaultKind::Conflict);
    faults.inject_once(
        FaultTarget::PublishWal,
        FaultKind::UncertainCommit {
            retry_after: Some(Duration::from_secs(9)),
        },
    );
    faults.inject_once(FaultTarget::GetObject, FaultKind::CorruptPayload);

    let store = base.with_faults(faults.clone());
    let Ok(client) = store.client().await else {
        panic!("client");
    };
    let public = client.public();

    // 1. Unavailable with Retry-After.
    let err1 = public.store_info().await;
    let Err(e1) = err1 else {
        panic!("expected Unavailable");
    };
    assert_eq!(e1.kind(), ErrorKind::Unavailable);
    assert!(e1.is_retryable());
    assert_eq!(
        e1.retry_advice(),
        RetryAdvice::Retry {
            after: Some(Duration::from_secs(5))
        }
    );
    // Subsequent call succeeds cleanly.
    assert!(public.store_info().await.is_ok());

    // Prepare a real delta for publish_wal fault tests.
    let Ok(mut sess) = public.begin_write() else {
        panic!("begin_write");
    };
    let Ok(blob) = sess.put_bytes(b"fault test").await else {
        panic!("put_bytes");
    };
    let Ok(delta) = sess.finish().await else {
        panic!("finish");
    };
    let Ok(ns) = Namespace::parse("fault-ns") else {
        panic!("ns");
    };
    let entries = vec![WalEntrySpec::live(
        ns,
        b"k".to_vec(),
        blob.blob_id.digest(),
        Vec::new(),
    )];

    // 2. Conflict.
    let Err(e2) = public.publish_wal(&delta, &entries).await else {
        panic!("expected Conflict");
    };
    assert_eq!(e2.kind(), ErrorKind::Conflict);
    assert_eq!(
        e2.retry_advice(),
        RetryAdvice::RereadBeforeRetry { after: None }
    );

    // 3. UncertainCommit.
    let Err(e3) = public.publish_wal(&delta, &entries).await else {
        panic!("expected UncertainCommit");
    };
    assert_eq!(e3.kind(), ErrorKind::UncertainCommit);
    assert_eq!(
        e3.retry_advice(),
        RetryAdvice::RereadBeforeRetry {
            after: Some(Duration::from_secs(9))
        }
    );

    // 4. CorruptPayload on GetObject.
    let Err(e4) = public
        .get_object(ObjectKind::Chunk, blob.blob_id.digest())
        .await
    else {
        panic!("expected CorruptPayload");
    };
    assert_eq!(e4.kind(), ErrorKind::IntegrityViolation);
    assert!(!e4.is_retryable());
    assert_eq!(faults.triggered_count(), 4);
}

#[test]
fn serde_round_trips_and_attenuation_public_api() {
    let digest = ObjectKind::Chunk.digest_of(b"serde check");
    let blob = BlobId::inline(digest);
    let Ok(blob_json) = serde_json::to_string(&blob) else {
        panic!("serialize blob");
    };
    assert_eq!(serde_json::from_str::<BlobId>(&blob_json).ok(), Some(blob));

    let Ok(dom) = Domain::private("team-alpha") else {
        panic!("private domain");
    };
    let Ok(dom_json) = serde_json::to_string(&dom) else {
        panic!("serialize domain");
    };
    assert_eq!(serde_json::from_str::<Domain>(&dom_json).ok(), Some(dom));

    // EndpointUrl deserialization rejects plaintext remote http:// fail-closed!
    assert!(serde_json::from_str::<EndpointUrl>("\"http://remote.example.com\"").is_err());
    assert!(serde_json::from_str::<EndpointUrl>("\"https://remote.example.com\"").is_ok());

    // Attenuation via TestStore-issued token works through public API alone.
    let Ok(store) = TestStore::new() else {
        panic!("TestStore");
    };
    let Ok(root_creds) = store.issue_token(TestTokenSpec::new("root-svc")) else {
        panic!("root token");
    };
    let delegate_key = SigningKey::from_bytes([0x88; 32]);
    let Ok(att) = root_creds.attenuate(
        Attenuation::new(
            delegate_key.clone(),
            vec![GrantSpec::new(
                Domain::public(),
                "catalog/ml-artifacts/**",
                vec![GrantVerb::Read],
            )],
        )
        .before(store.now() + 600),
    ) else {
        panic!("attenuate");
    };
    assert_eq!(att.attenuation_depth(), 1);
    assert_eq!(att.holder_public_key(), delegate_key.public_key());

    // WriterPool public API.
    let Ok(pool) = WriterPool::new("ephemeral", 8) else {
        panic!("WriterPool");
    };
    assert_eq!(pool.size(), 8);
    assert_eq!(pool.all_slots().len(), 8);
    let _cap = WriteCapability::pool(root_creds, Arc::new(pool));
}
