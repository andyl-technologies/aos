// SPDX-License-Identifier: AGPL-3.0-only
//! Conditional PutObject / CompleteMultipartUpload against a real Garage
//! process. Backported from Deuxfleurs/garage#1649 with the AOS additions
//! at the end of this file.

use crate::common;
use aws_sdk_s3::error::SdkError;
use aws_sdk_s3::primitives::ByteStream;
use aws_sdk_s3::types::{CompletedMultipartUpload, CompletedPart};
use aws_sdk_s3::Client;

const KEY: &str = "conditional";
const BODY1: &[u8] = b"first body";
const BODY2: &[u8] = b"second body";

fn status<T, E: std::fmt::Debug>(res: Result<T, SdkError<E>>) -> u16 {
	match res {
		Ok(_) => 200,
		Err(SdkError::ServiceError(se)) => se.raw().status().as_u16(),
		Err(e) => panic!("unexpected error: {:?}", e),
	}
}

async fn get_body(client: &Client, bucket: &str, key: &str) -> Vec<u8> {
	let o = client
		.get_object()
		.bucket(bucket)
		.key(key)
		.send()
		.await
		.unwrap();
	o.body.collect().await.unwrap().into_bytes().to_vec()
}

async fn put(client: &Client, bucket: &str, key: &str, body: &[u8]) -> String {
	client
		.put_object()
		.bucket(bucket)
		.key(key)
		.body(ByteStream::from(body.to_vec()))
		.send()
		.await
		.unwrap()
		.e_tag
		.unwrap()
}

#[tokio::test]
async fn test_put_if_none_match() {
	let ctx = common::context();
	let bucket = ctx.create_bucket("put-if-none-match");

	// Small (inline) and large (block-backed) objects take different paths
	let large = vec![0x42u8; 1024 * 1024];
	for (key, body) in [("small", BODY1), ("large", &large[..])] {
		let r = ctx
			.client
			.put_object()
			.bucket(&bucket)
			.key(key)
			.if_none_match("*")
			.body(ByteStream::from(body.to_vec()))
			.send()
			.await;
		assert_eq!(status(r), 200);

		let r = ctx
			.client
			.put_object()
			.bucket(&bucket)
			.key(key)
			.if_none_match("*")
			.body(ByteStream::from(BODY2.to_vec()))
			.send()
			.await;
		assert_eq!(status(r), 412);
		assert_eq!(get_body(&ctx.client, &bucket, key).await, body);

		ctx.client
			.delete_object()
			.bucket(&bucket)
			.key(key)
			.send()
			.await
			.unwrap();

		let r = ctx
			.client
			.put_object()
			.bucket(&bucket)
			.key(key)
			.if_none_match("*")
			.body(ByteStream::from(BODY2.to_vec()))
			.send()
			.await;
		assert_eq!(status(r), 200);
		assert_eq!(get_body(&ctx.client, &bucket, key).await, BODY2);
	}
}

#[tokio::test]
async fn test_put_if_match() {
	let ctx = common::context();
	let bucket = ctx.create_bucket("put-if-match");

	let r = ctx
		.client
		.put_object()
		.bucket(&bucket)
		.key(KEY)
		.if_match("\"d41d8cd98f00b204e9800998ecf8427e\"")
		.body(ByteStream::from_static(BODY1))
		.send()
		.await;
	assert_eq!(status(r), 404);
	let r = ctx
		.client
		.head_object()
		.bucket(&bucket)
		.key(KEY)
		.send()
		.await;
	assert_eq!(status(r), 404);

	let etag1 = put(&ctx.client, &bucket, KEY, BODY1).await;

	let r = ctx
		.client
		.put_object()
		.bucket(&bucket)
		.key(KEY)
		.if_match("\"00000000000000000000000000000000\"")
		.body(ByteStream::from_static(BODY2))
		.send()
		.await;
	assert_eq!(status(r), 412);
	assert_eq!(get_body(&ctx.client, &bucket, KEY).await, BODY1);

	let r = ctx
		.client
		.put_object()
		.bucket(&bucket)
		.key(KEY)
		.if_match(&etag1)
		.body(ByteStream::from_static(BODY2))
		.send()
		.await
		.unwrap();
	let etag2 = r.e_tag.unwrap();
	assert_ne!(etag1, etag2);
	assert_eq!(get_body(&ctx.client, &bucket, KEY).await, BODY2);

	// The old ETag no longer matches
	let r = ctx
		.client
		.put_object()
		.bucket(&bucket)
		.key(KEY)
		.if_match(&etag1)
		.body(ByteStream::from_static(BODY1))
		.send()
		.await;
	assert_eq!(status(r), 412);

	// A deleted object is missing
	ctx.client
		.delete_object()
		.bucket(&bucket)
		.key(KEY)
		.send()
		.await
		.unwrap();
	let r = ctx
		.client
		.put_object()
		.bucket(&bucket)
		.key(KEY)
		.if_match(&etag2)
		.body(ByteStream::from_static(BODY1))
		.send()
		.await;
	assert_eq!(status(r), 404);
}

/// Large enough to be stored in blocks, which widens the window between the
/// precondition check and the commit.
fn writer_body(i: usize) -> Vec<u8> {
	vec![i as u8; 256 * 1024]
}

#[tokio::test]
async fn test_put_if_none_match_concurrent() {
	const N: usize = 16;
	let ctx = common::context();
	let bucket = ctx.create_bucket("put-if-none-match-race");

	let tasks = (0..N)
		.map(|i| {
			let client = ctx.client.clone();
			let bucket = bucket.clone();
			tokio::spawn(async move {
				let body = writer_body(i);
				let r = client
					.put_object()
					.bucket(&bucket)
					.key(KEY)
					.if_none_match("*")
					.body(ByteStream::from(body.clone()))
					.send()
					.await;
				(status(r), body)
			})
		})
		.collect::<Vec<_>>();

	let mut winners = vec![];
	for t in tasks {
		let (code, body) = t.await.unwrap();
		match code {
			200 => winners.push(body),
			412 => (),
			c => panic!("unexpected status {}", c),
		}
	}
	assert_eq!(winners.len(), 1);
	assert_eq!(get_body(&ctx.client, &bucket, KEY).await, winners[0]);
}

#[tokio::test]
async fn test_put_if_match_concurrent() {
	const N: usize = 16;
	let ctx = common::context();
	let bucket = ctx.create_bucket("put-if-match-race");
	let etag = put(&ctx.client, &bucket, KEY, BODY1).await;

	let tasks = (0..N)
		.map(|i| {
			let client = ctx.client.clone();
			let bucket = bucket.clone();
			let etag = etag.clone();
			tokio::spawn(async move {
				let body = writer_body(i);
				let r = client
					.put_object()
					.bucket(&bucket)
					.key(KEY)
					.if_match(etag)
					.body(ByteStream::from(body.clone()))
					.send()
					.await;
				(status(r), body)
			})
		})
		.collect::<Vec<_>>();

	let mut winners = vec![];
	for t in tasks {
		let (code, body) = t.await.unwrap();
		match code {
			200 => winners.push(body),
			412 => (),
			c => panic!("unexpected status {}", c),
		}
	}
	assert_eq!(winners.len(), 1);
	assert_eq!(get_body(&ctx.client, &bucket, KEY).await, winners[0]);
}

async fn upload_one_part(
	client: &Client,
	bucket: &str,
	key: &str,
	body: &[u8],
) -> (String, CompletedMultipartUpload) {
	let up = client
		.create_multipart_upload()
		.bucket(bucket)
		.key(key)
		.send()
		.await
		.unwrap();
	let upload_id = up.upload_id.unwrap();
	let part = client
		.upload_part()
		.bucket(bucket)
		.key(key)
		.upload_id(&upload_id)
		.part_number(1)
		.body(ByteStream::from(body.to_vec()))
		.send()
		.await
		.unwrap();
	let cmp = CompletedMultipartUpload::builder()
		.parts(
			CompletedPart::builder()
				.part_number(1)
				.e_tag(part.e_tag.unwrap())
				.build(),
		)
		.build();
	(upload_id, cmp)
}

#[tokio::test]
async fn test_complete_multipart_if_none_match() {
	let ctx = common::context();
	let bucket = ctx.create_bucket("mpu-if-none-match");

	// New key: completes
	let (uid, cmp) = upload_one_part(&ctx.client, &bucket, KEY, BODY1).await;
	let r = ctx
		.client
		.complete_multipart_upload()
		.bucket(&bucket)
		.key(KEY)
		.upload_id(&uid)
		.multipart_upload(cmp)
		.if_none_match("*")
		.send()
		.await;
	assert_eq!(status(r), 200);
	assert_eq!(get_body(&ctx.client, &bucket, KEY).await, BODY1);

	// Existing key: rejected, object unchanged, upload can still be aborted
	let (uid, cmp) = upload_one_part(&ctx.client, &bucket, KEY, BODY2).await;
	let r = ctx
		.client
		.complete_multipart_upload()
		.bucket(&bucket)
		.key(KEY)
		.upload_id(&uid)
		.multipart_upload(cmp)
		.if_none_match("*")
		.send()
		.await;
	assert_eq!(status(r), 412);
	assert_eq!(get_body(&ctx.client, &bucket, KEY).await, BODY1);
	ctx.client
		.abort_multipart_upload()
		.bucket(&bucket)
		.key(KEY)
		.upload_id(&uid)
		.send()
		.await
		.unwrap();

	// If-Match with the current ETag: completes
	let etag = ctx
		.client
		.head_object()
		.bucket(&bucket)
		.key(KEY)
		.send()
		.await
		.unwrap()
		.e_tag
		.unwrap();
	let (uid, cmp) = upload_one_part(&ctx.client, &bucket, KEY, BODY2).await;
	let r = ctx
		.client
		.complete_multipart_upload()
		.bucket(&bucket)
		.key(KEY)
		.upload_id(&uid)
		.multipart_upload(cmp)
		.if_match(etag)
		.send()
		.await;
	assert_eq!(status(r), 200);
	assert_eq!(get_body(&ctx.client, &bucket, KEY).await, BODY2);
}

// ---- AOS additions ----

#[tokio::test]
async fn test_put_if_match_unquoted_etag() {
	let ctx = common::context();
	let bucket = ctx.create_bucket("put-if-match-unquoted");
	let etag = put(&ctx.client, &bucket, KEY, BODY1).await;

	let unquoted = etag.trim_matches('"').to_string();
	assert_ne!(unquoted, etag);
	let r = ctx
		.client
		.put_object()
		.bucket(&bucket)
		.key(KEY)
		.if_match(unquoted)
		.body(ByteStream::from_static(BODY2))
		.send()
		.await;
	assert_eq!(status(r), 200);
	assert_eq!(get_body(&ctx.client, &bucket, KEY).await, BODY2);
}

#[tokio::test]
async fn test_put_unsupported_preconditions() {
	let ctx = common::context();
	let bucket = ctx.create_bucket("put-unsupported-preconditions");
	let etag = put(&ctx.client, &bucket, KEY, BODY1).await;

	// If-None-Match only accepts `*` on writes.
	let r = ctx
		.client
		.put_object()
		.bucket(&bucket)
		.key(KEY)
		.if_none_match(&etag)
		.body(ByteStream::from_static(BODY2))
		.send()
		.await;
	assert_eq!(status(r), 501);

	// Both headers at once can never hold.
	let r = ctx
		.client
		.put_object()
		.bucket(&bucket)
		.key(KEY)
		.if_match(&etag)
		.if_none_match("*")
		.body(ByteStream::from_static(BODY2))
		.send()
		.await;
	assert_eq!(status(r), 501);

	assert_eq!(get_body(&ctx.client, &bucket, KEY).await, BODY1);
}

#[tokio::test]
async fn test_put_checksum_sha256_with_precondition() {
	use aws_sdk_s3::types::{ChecksumAlgorithm, ChecksumMode};

	let ctx = common::context();
	let bucket = ctx.create_bucket("put-checksum-precondition");

	// The conditional path must keep verifying and storing x-amz-checksum-sha256.
	let r = ctx
		.client
		.put_object()
		.bucket(&bucket)
		.key(KEY)
		.if_none_match("*")
		.checksum_algorithm(ChecksumAlgorithm::Sha256)
		.body(ByteStream::from_static(BODY1))
		.send()
		.await
		.unwrap();
	let stored = r.checksum_sha256.unwrap();

	let head = ctx
		.client
		.head_object()
		.bucket(&bucket)
		.key(KEY)
		.checksum_mode(ChecksumMode::Enabled)
		.send()
		.await
		.unwrap();
	assert_eq!(head.checksum_sha256, Some(stored));
}
