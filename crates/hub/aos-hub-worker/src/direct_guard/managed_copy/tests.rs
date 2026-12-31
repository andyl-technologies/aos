//! Unit tests for managed R2 server-side copy planning, signing, XML, and waves.

use std::cell::{Cell, RefCell};
use std::time::Duration;

use aos_hub_db::direct_upload::{
    DirectHostedSdkObjectReceipt, MAX_DIRECT_OBJECT_BYTES, MAX_DIRECT_PART_BYTES,
    MIN_DIRECT_PART_BYTES, WireInteger,
};
use aos_hub_service::s3surface::{
    parse_direct_complete_multipart, parse_direct_create_multipart, parse_direct_upload_part_copy,
};

use super::{
    CopiedPartReceipt, CopyPartSpec, ManagedS3Endpoint, SERVER_COPY_CONCURRENCY,
    SERVER_COPY_PART_BYTES, complete_copy_multipart_xml, plan_copy_parts, run_copy_waves,
    sign_complete_multipart, sign_create_multipart, sign_upload_part_copy, validate_copied_parts,
    verify_final_receipt, verify_source_incarnation,
};

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;
const NOW: i64 = 1_760_000_000;

fn endpoint() -> ManagedS3Endpoint<'static> {
    ManagedS3Endpoint {
        account_id: "0123456789abcdef0123456789abcdef",
        bucket_name: "hub-managed-surfaces",
        access_key: "AKIAMANAGEDR2COPY00001",
        secret_key: "managed-r2-secret-key-for-unit-tests-only",
        s3_host_override: None,
    }
}

fn receipt(version: &str, etag: &str, byte_size: u64) -> DirectHostedSdkObjectReceipt {
    DirectHostedSdkObjectReceipt {
        version: version.into(),
        etag: etag.into(),
        byte_size: WireInteger::new(byte_size),
    }
}

#[test]
fn plan_copy_parts_handles_single_exact_multiples_634mib_and_5gib() {
    // 1-byte and sub-5MiB single-part objects are valid single-part copies.
    let tiny = plan_copy_parts(1, SERVER_COPY_PART_BYTES).unwrap();
    assert_eq!(
        tiny,
        vec![CopyPartSpec {
            part_number: 1,
            first_byte: 0,
            last_byte: 0,
        }]
    );

    let exactly_64m = plan_copy_parts(64 * MIB, SERVER_COPY_PART_BYTES).unwrap();
    assert_eq!(
        exactly_64m,
        vec![CopyPartSpec {
            part_number: 1,
            first_byte: 0,
            last_byte: 64 * MIB - 1,
        }]
    );

    // Exact multiple of 64 MiB -> 2 uniform 64 MiB parts.
    let exactly_128m = plan_copy_parts(128 * MIB, SERVER_COPY_PART_BYTES).unwrap();
    assert_eq!(exactly_128m.len(), 2);
    assert_eq!(exactly_128m[0].byte_size().unwrap(), 64 * MIB);
    assert_eq!(exactly_128m[1].byte_size().unwrap(), 64 * MIB);
    assert_eq!(exactly_128m[1].first_byte, 64 * MIB);
    assert_eq!(exactly_128m[1].last_byte, 128 * MIB - 1);

    // 634.8 MiB -> 9 uniform 64 MiB parts + 1 tail part = 10 parts total.
    let size_634_8m = 634 * MIB + 800 * 1024;
    let parts_634 = plan_copy_parts(size_634_8m, SERVER_COPY_PART_BYTES).unwrap();
    assert_eq!(parts_634.len(), 10);
    for (index, part) in parts_634.iter().enumerate() {
        assert_eq!(part.part_number as usize, index + 1);
        assert_eq!(part.first_byte, index as u64 * 64 * MIB);
        if index < 9 {
            assert_eq!(part.byte_size().unwrap(), 64 * MIB);
        } else {
            assert_eq!(part.byte_size().unwrap(), size_634_8m - 9 * 64 * MIB);
            assert_eq!(part.last_byte, size_634_8m - 1);
        }
    }

    // 5 GiB ceiling -> 80 uniform 64 MiB parts.
    let parts_5g = plan_copy_parts(5 * GIB, SERVER_COPY_PART_BYTES).unwrap();
    assert_eq!(parts_5g.len(), 80);
    assert!(
        parts_5g
            .iter()
            .all(|part| part.byte_size().unwrap() == 64 * MIB)
    );
    assert_eq!(parts_5g.last().unwrap().last_byte, 5 * GIB - 1);

    // 16 GiB protocol ceiling -> 256 uniform 64 MiB parts.
    let parts_16g = plan_copy_parts(MAX_DIRECT_OBJECT_BYTES, SERVER_COPY_PART_BYTES).unwrap();
    assert_eq!(parts_16g.len(), 256);
    assert_eq!(
        parts_16g.last().unwrap().last_byte,
        MAX_DIRECT_OBJECT_BYTES - 1
    );
}

#[test]
fn plan_copy_parts_rejects_zero_oversized_and_bad_part_sizes() {
    assert!(plan_copy_parts(0, SERVER_COPY_PART_BYTES).is_err());
    assert!(plan_copy_parts(MAX_DIRECT_OBJECT_BYTES + 1, SERVER_COPY_PART_BYTES).is_err());
    assert!(plan_copy_parts(10 * MIB, MIN_DIRECT_PART_BYTES - 1).is_err());
    assert!(plan_copy_parts(10 * MIB, MAX_DIRECT_PART_BYTES + 1).is_err());

    let inverted = CopyPartSpec {
        part_number: 1,
        first_byte: 100,
        last_byte: 99,
    };
    assert!(inverted.byte_size().is_err());

    let part_zero = CopyPartSpec {
        part_number: 0,
        first_byte: 0,
        last_byte: 0,
    };
    assert!(part_zero.byte_size().is_err());

    let oversized_part = CopyPartSpec {
        part_number: 1,
        first_byte: 0,
        last_byte: MAX_DIRECT_PART_BYTES,
    };
    assert!(oversized_part.byte_size().is_err());
}

#[test]
fn signing_xml_parsing_and_completion_assembly_match_r2_s3_contract() {
    let ep = endpoint();
    let source_key = ".aos-direct-upload/session-abc/1/blob";
    let dest_key = "caches/main/blobs/sha256/deadbeef";

    let create = sign_create_multipart(&ep, dest_key, NOW).unwrap();
    assert!(
        create
            .url
            .starts_with("https://0123456789abcdef0123456789abcdef.r2.cloudflarestorage.com/hub-managed-surfaces/caches/main/blobs/sha256/deadbeef?")
    );
    assert!(create.url.contains("uploads="));
    assert!(create.url.contains("X-Amz-Signature="));
    assert!(!create.url.contains(ep.secret_key));
    assert!(create.required_headers.is_empty());

    let create_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><InitiateMultipartUploadResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Bucket>{}</Bucket><Key>{dest_key}</Key><UploadId>r2-upload-42</UploadId></InitiateMultipartUploadResult>",
        ep.bucket_name
    );
    let upload_id = parse_direct_create_multipart(&create_xml, ep.bucket_name, dest_key).unwrap();
    assert_eq!(upload_id, "r2-upload-42");

    let size = 64 * MIB + 4096;
    let specs = plan_copy_parts(size, SERVER_COPY_PART_BYTES).unwrap();
    assert_eq!(specs.len(), 2);

    let copy_req =
        sign_upload_part_copy(&ep, source_key, dest_key, &upload_id, &specs[0], NOW).unwrap();
    assert!(copy_req.url.contains("partNumber=1"));
    assert!(copy_req.url.contains("uploadId=r2-upload-42"));
    assert!(
        copy_req
            .url
            .contains("X-Amz-SignedHeaders=host%3Bx-amz-copy-source%3Bx-amz-copy-source-range")
    );
    let headers: std::collections::BTreeMap<&str, &str> = copy_req
        .required_headers
        .iter()
        .map(|h| (h.name.as_str(), h.value.as_str()))
        .collect();
    assert_eq!(
        headers.get("x-amz-copy-source"),
        Some(&"/hub-managed-surfaces/.aos-direct-upload/session-abc/1/blob")
    );
    assert_eq!(
        headers.get("x-amz-copy-source-range"),
        Some(&"bytes=0-67108863")
    );

    let copy_xml_1 = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><CopyPartResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><ETag>&quot;part-etag-1&quot;</ETag><LastModified>2026-12-24T06:00:00.000Z</LastModified></CopyPartResult>";
    let copy_xml_2 = "<CopyPartResult><ETag>&quot;part-etag-2&quot;</ETag></CopyPartResult>";
    let copied = vec![
        CopiedPartReceipt {
            spec: specs[0],
            etag: parse_direct_upload_part_copy(copy_xml_1).unwrap().etag,
        },
        CopiedPartReceipt {
            spec: specs[1],
            etag: parse_direct_upload_part_copy(copy_xml_2).unwrap().etag,
        },
    ];
    let body = complete_copy_multipart_xml(size, &specs, &copied).unwrap();
    assert_eq!(
        body,
        "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>&quot;part-etag-1&quot;</ETag></Part><Part><PartNumber>2</PartNumber><ETag>&quot;part-etag-2&quot;</ETag></Part></CompleteMultipartUpload>"
    );

    let complete_req = sign_complete_multipart(&ep, dest_key, &upload_id, NOW).unwrap();
    assert!(complete_req.url.contains("uploadId=r2-upload-42"));
    assert!(complete_req.url.contains("X-Amz-Signature="));
    assert!(!complete_req.url.contains(ep.secret_key));

    let complete_xml = format!(
        "<CompleteMultipartUploadResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Bucket>{}</Bucket><Key>{dest_key}</Key><ETag>&quot;final-etag-2&quot;</ETag></CompleteMultipartUploadResult>",
        ep.bucket_name
    );
    let completed =
        parse_direct_complete_multipart(&complete_xml, ep.bucket_name, dest_key).unwrap();
    assert_eq!(completed.etag, "\"final-etag-2\"");

    let head = receipt("r2-version-final-1", "\"final-etag-2\"", size);
    verify_final_receipt(&head, &completed.etag, WireInteger::new(size)).unwrap();

    // Mismatched ETag or byte size on final HEAD must fail closed.
    let wrong_etag = receipt("r2-version-final-1", "\"other-etag\"", size);
    assert!(verify_final_receipt(&wrong_etag, &completed.etag, WireInteger::new(size)).is_err());
    let wrong_size = receipt("r2-version-final-1", "\"final-etag-2\"", size - 1);
    assert!(verify_final_receipt(&wrong_size, &completed.etag, WireInteger::new(size)).is_err());

    // Embedded S3 error inside HTTP 200 CopyPartResult XML must be rejected.
    assert!(parse_direct_upload_part_copy("<Error><Code>InternalError</Code></Error>").is_err());

    // Debug output never leaks credentials or coordinates.
    let debug = format!("{ep:?}");
    assert!(!debug.contains(ep.secret_key));
    assert!(!debug.contains(ep.access_key));
    assert!(!debug.contains(ep.account_id));
}

#[test]
fn source_incarnation_check_detects_pre_and_post_copy_mutation() {
    let closed = receipt("v-closed-1", "\"etag-closed-1\"", 64 * MIB);
    let expected_size = WireInteger::new(64 * MIB);

    // Exact match passes.
    verify_source_incarnation(Some(&closed), &closed, expected_size).unwrap();

    // Missing source object fails closed.
    assert!(verify_source_incarnation(None, &closed, expected_size).is_err());

    // Changed version between pre-head and post-head fails closed.
    let mutated_version = receipt("v-closed-2", "\"etag-closed-1\"", 64 * MIB);
    assert!(verify_source_incarnation(Some(&mutated_version), &closed, expected_size).is_err());

    // Changed ETag fails closed.
    let mutated_etag = receipt("v-closed-1", "\"etag-mutated\"", 64 * MIB);
    assert!(verify_source_incarnation(Some(&mutated_etag), &closed, expected_size).is_err());

    // Changed size fails closed.
    let mutated_size = receipt("v-closed-1", "\"etag-closed-1\"", 64 * MIB + 1);
    assert!(verify_source_incarnation(Some(&mutated_size), &closed, expected_size).is_err());

    // Non-uniform copied parts fail validation.
    let non_uniform_specs = vec![
        CopyPartSpec {
            part_number: 1,
            first_byte: 0,
            last_byte: 8 * MIB - 1,
        },
        CopyPartSpec {
            part_number: 2,
            first_byte: 8 * MIB,
            last_byte: 24 * MIB - 1,
        },
        CopyPartSpec {
            part_number: 3,
            first_byte: 24 * MIB,
            last_byte: 30 * MIB - 1,
        },
    ];
    let non_uniform_copied: Vec<CopiedPartReceipt> = non_uniform_specs
        .iter()
        .map(|spec| CopiedPartReceipt {
            spec: *spec,
            etag: format!("\"etag-{}\"", spec.part_number),
        })
        .collect();
    assert!(validate_copied_parts(30 * MIB, &non_uniform_specs, &non_uniform_copied).is_err());
}

#[tokio::test]
async fn copy_waves_run_in_parallel_checkpoint_partial_progress_and_resume_cleanly() {
    // 634.8 MiB -> 10 parts -> 2 waves at concurrency 8 (wave 1: 8 parts, wave 2: 2 parts).
    let size = 634 * MIB + 800 * 1024;
    let specs = plan_copy_parts(size, SERVER_COPY_PART_BYTES).unwrap();
    assert_eq!(specs.len(), 10);

    let checkpointed = RefCell::new(vec![None; specs.len()]);
    let dispatched = RefCell::new(Vec::<u32>::new());
    let active = Cell::new(0usize);
    let peak = Cell::new(0usize);
    let fail_part_5 = Cell::new(true);
    let barrier = tokio::sync::Barrier::new(SERVER_COPY_CONCURRENCY);

    // First attempt: wave 1 dispatches 8 parts concurrently; part 5 fails transiently.
    // The other 7 parts in wave 1 must be drained and checkpointed; wave 2 must not start.
    let initial = checkpointed.borrow().clone();
    let first = tokio::time::timeout(
        Duration::from_secs(2),
        run_copy_waves(
            size,
            &specs,
            initial,
            SERVER_COPY_CONCURRENCY,
            || Ok(()),
            |spec| {
                let dispatched = &dispatched;
                let active = &active;
                let peak = &peak;
                let fail_part_5 = &fail_part_5;
                let barrier = &barrier;
                async move {
                    dispatched.borrow_mut().push(spec.part_number);
                    active.set(active.get() + 1);
                    peak.set(peak.get().max(active.get()));
                    barrier.wait().await;
                    active.set(active.get() - 1);
                    if spec.part_number == 5 && fail_part_5.get() {
                        anyhow::bail!("transient R2 503");
                    }
                    Ok(CopiedPartReceipt {
                        spec,
                        etag: format!("\"copied-{}\"", spec.part_number),
                    })
                }
            },
            |receipt| {
                let checkpointed = &checkpointed;
                async move {
                    let index = (receipt.spec.part_number - 1) as usize;
                    checkpointed.borrow_mut()[index] = Some(receipt);
                    Ok(())
                }
            },
        ),
    )
    .await
    .expect("wave 1 must run all 8 parts concurrently");

    assert!(first.is_err());
    assert_eq!(peak.get(), SERVER_COPY_CONCURRENCY);
    assert_eq!(dispatched.borrow().len(), 8);
    assert!(checkpointed.borrow()[4].is_none());
    assert_eq!(
        checkpointed
            .borrow()
            .iter()
            .filter(|entry| entry.is_some())
            .count(),
        7
    );

    // Retry: only missing parts (5, 9, 10) are dispatched; parts 1..=4, 6..=8 replay from checkpoint.
    fail_part_5.set(false);
    dispatched.borrow_mut().clear();
    let existing = checkpointed.borrow().clone();
    let resumed = run_copy_waves(
        size,
        &specs,
        existing,
        SERVER_COPY_CONCURRENCY,
        || Ok(()),
        |spec| {
            let dispatched = &dispatched;
            async move {
                dispatched.borrow_mut().push(spec.part_number);
                Ok(CopiedPartReceipt {
                    spec,
                    etag: format!("\"copied-{}\"", spec.part_number),
                })
            }
        },
        |receipt| {
            let checkpointed = &checkpointed;
            async move {
                let index = (receipt.spec.part_number - 1) as usize;
                checkpointed.borrow_mut()[index] = Some(receipt);
                Ok(())
            }
        },
    )
    .await
    .unwrap();

    assert_eq!(*dispatched.borrow(), vec![5, 9, 10]);
    assert_eq!(resumed.len(), 10);
    for (index, item) in resumed.iter().enumerate() {
        assert_eq!(item.spec, specs[index]);
        assert_eq!(item.etag, format!("\"copied-{}\"", index + 1));
    }
}

#[tokio::test]
async fn copy_waves_stop_before_next_wave_on_permission_expiry_and_reject_bad_receipts() {
    let size = 634 * MIB + 800 * 1024;
    let specs = plan_copy_parts(size, SERVER_COPY_PART_BYTES).unwrap();
    let checkpointed = RefCell::new(vec![None; specs.len()]);
    let wave_checks = Cell::new(0u32);
    let dispatched = RefCell::new(Vec::<u32>::new());

    // Permission expires after wave 1 completes; wave 2 must not dispatch.
    let initial = checkpointed.borrow().clone();
    let expired = run_copy_waves(
        size,
        &specs,
        initial,
        SERVER_COPY_CONCURRENCY,
        || {
            let count = wave_checks.get();
            wave_checks.set(count + 1);
            if count == 0 {
                Ok(())
            } else {
                anyhow::bail!("direct final dispatch authorization expired")
            }
        },
        |spec| {
            let dispatched = &dispatched;
            async move {
                dispatched.borrow_mut().push(spec.part_number);
                Ok(CopiedPartReceipt {
                    spec,
                    etag: format!("\"copied-{}\"", spec.part_number),
                })
            }
        },
        |receipt| {
            let checkpointed = &checkpointed;
            async move {
                let index = (receipt.spec.part_number - 1) as usize;
                checkpointed.borrow_mut()[index] = Some(receipt);
                Ok(())
            }
        },
    )
    .await;

    assert!(expired.is_err());
    assert_eq!(*dispatched.borrow(), (1..=8).collect::<Vec<_>>());
    assert_eq!(
        checkpointed
            .borrow()
            .iter()
            .filter(|entry| entry.is_some())
            .count(),
        8
    );

    // Weak or mutated provider receipt must not be checkpointed.
    let existing = checkpointed.borrow().clone();
    let bad = run_copy_waves(
        size,
        &specs,
        existing,
        SERVER_COPY_CONCURRENCY,
        || Ok(()),
        |spec| async move {
            Ok(CopiedPartReceipt {
                spec,
                etag: "W/\"weak-etag\"".into(),
            })
        },
        |receipt| {
            let checkpointed = &checkpointed;
            async move {
                let index = (receipt.spec.part_number - 1) as usize;
                checkpointed.borrow_mut()[index] = Some(receipt);
                Ok(())
            }
        },
    )
    .await;

    assert!(bad.is_err());
    assert!(checkpointed.borrow()[8].is_none());
    assert!(checkpointed.borrow()[9].is_none());
}
