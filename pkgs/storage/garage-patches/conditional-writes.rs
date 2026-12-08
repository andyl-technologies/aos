// SPDX-License-Identifier: AGPL-3.0-only
//! Conditional writes (`If-None-Match: *` and `If-Match: <etag>`) for
//! `PutObject` and `CompleteMultipartUpload`.
//!
//! Backported from the upstream Garage pull request "S3 API: best-effort
//! conditional writes" (Deuxfleurs/garage#1649) onto Garage 2.3.0, with the
//! adaptations listed in the AOS `garage-patches/README.md`.
//!
//! # Semantics
//!
//! - `If-None-Match: *` fails with `412 PreconditionFailed` when the key has a
//!   current version that is not a delete marker. Any other `If-None-Match`
//!   value fails with `501 NotImplemented`.
//! - `If-Match: <etag>[, <etag>...]` fails with `412 PreconditionFailed` unless
//!   the current version's ETag is one of the listed values. Quoted and
//!   unquoted ETags are equivalent and `*` matches any existing object. A
//!   missing key, or one whose current version is a delete marker, fails with
//!   `404 NoSuchKey`, as documented by AWS.
//! - Sending both headers fails with `501 NotImplemented`: the combination can
//!   never be satisfied and AWS documents each header only on its own.
//!
//! The current version is the complete version with the greatest
//! `(timestamp, uuid)`, which is the version GET and HEAD serve. In-progress
//! uploads are never current.
//!
//! # Consistency guarantees
//!
//! Garage has no consensus algorithm, so these preconditions are **not** a
//! cluster-wide compare-and-swap:
//!
//! - The precondition is evaluated on the node that handles the request,
//!   against the object entry read with a quorum read.
//! - Conditional writes to the same key that arrive at the same node are
//!   serialized by an in-process lock, held from the precondition check until
//!   the new version is committed to the object table. The commit runs in its
//!   own task, so a client disconnect cannot release the lock while the
//!   insert is still in flight. On a single-node deployment, or when all
//!   writers go through the same node, this gives compare-and-swap semantics
//!   among conditional writes.
//! - A conditional write that starts after another write to the same key has
//!   returned successfully observes that write, provided read and write
//!   quorums intersect, i.e. with `consistency_mode = "consistent"` (the
//!   default).
//! - Two conditional writes to the same key that run concurrently on
//!   **different** nodes can both see the precondition hold and both succeed.
//!   The version with the highest timestamp then becomes the current one.
//! - Unconditional writes do not take the lock and are not ordered with
//!   respect to conditional writes.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};

use hyper::header::{HeaderMap, IF_MATCH, IF_NONE_MATCH};

use garage_model::garage::Garage;
use garage_util::data::Uuid;

use garage_api_common::common_error::CommonError;

use garage_model::s3::object_table::*;

use crate::error::*;

/// Write preconditions parsed from `If-Match` / `If-None-Match`.
#[derive(Debug, Clone)]
pub(crate) enum WritePreconditions {
	/// `If-None-Match: *`: the key must not have a current data version.
	IfNoneMatchAny,
	/// `If-Match`: entity tags without quotes; `*` matches any existing object.
	IfMatch(Vec<String>),
}

impl WritePreconditions {
	/// Parses the write precondition headers.
	///
	/// Returns `Ok(None)` for an unconditional request, so those requests take
	/// exactly the same code path as before this patch.
	pub(crate) fn parse(headers: &HeaderMap) -> Result<Option<Self>, Error> {
		let if_match = headers.get(IF_MATCH).map(|x| x.to_str()).transpose()?;
		let if_none_match = headers.get(IF_NONE_MATCH).map(|x| x.to_str()).transpose()?;

		match (if_match, if_none_match) {
			(None, None) => Ok(None),
			(Some(_), Some(_)) => Err(CommonError::NotImplemented(
				"If-Match and If-None-Match cannot be combined on writes".into(),
			)
			.into()),
			(None, Some(inm)) if inm.trim() == "*" => Ok(Some(Self::IfNoneMatchAny)),
			(None, Some(_)) => Err(CommonError::NotImplemented(
				"If-None-Match on writes only supports the value `*`".into(),
			)
			.into()),
			(Some(im), None) => {
				let etags = parse_etag_list(im);
				if etags.is_empty() {
					return Err(Error::bad_request("If-Match requires an entity tag"));
				}
				Ok(Some(Self::IfMatch(etags)))
			}
		}
	}

	/// Checks the preconditions against the current state of the object.
	pub(crate) fn check(&self, object: Option<&Object>) -> Result<(), Error> {
		let current_etag = object.and_then(current_data_etag);

		match (self, current_etag) {
			(Self::IfNoneMatchAny, None) => Ok(()),
			(Self::IfNoneMatchAny, Some(_)) => Err(Error::PreconditionFailed),
			(Self::IfMatch(_), None) => Err(Error::NoSuchKey),
			(Self::IfMatch(etags), Some(cur)) => {
				if etags.iter().any(|e| e == "*" || e == cur) {
					Ok(())
				} else {
					Err(Error::PreconditionFailed)
				}
			}
		}
	}
}

/// Splits an entity-tag list and strips the optional quotes around each tag,
/// so that `"abc"` and `abc` compare equal, as on AWS S3.
fn parse_etag_list(v: &str) -> Vec<String> {
	v.split(',')
		.map(|m| m.trim().trim_matches('"').to_string())
		.filter(|m| !m.is_empty())
		.collect()
}

/// Returns the current complete version, delete markers included.
fn current_version(object: &Object) -> Option<&ObjectVersion> {
	object.versions().iter().rev().find(|v| v.is_complete())
}

/// Returns the entity tag of the current version, unless it is a delete marker.
fn current_data_etag(object: &Object) -> Option<&str> {
	match &current_version(object)?.state {
		ObjectVersionState::Complete(ObjectVersionData::Inline(meta, _))
		| ObjectVersionState::Complete(ObjectVersionData::FirstBlock(meta, _)) => {
			Some(meta.etag.as_str())
		}
		_ => None,
	}
}

/// Returns whether the current version, delete markers included, sorts after
/// `version` and would therefore keep `version` from becoming current.
///
/// Versions are ordered by `(timestamp, uuid)`, like the object table's CRDT.
pub(crate) fn current_version_supersedes(object: Option<&Object>, version: &ObjectVersion) -> bool {
	object
		.and_then(current_version)
		.is_some_and(|cur| (cur.timestamp, cur.uuid) > (version.timestamp, version.uuid))
}

// ---- per-key lock, local to this process ----

type LockKey = (Uuid, String);

/// Live per-key locks. An entry exists only while a guard or a waiter holds
/// its `Arc`, so the map stays bounded by the number of in-flight writes.
static KEY_LOCKS: LazyLock<Mutex<HashMap<LockKey, Arc<tokio::sync::Mutex<()>>>>> =
	LazyLock::new(Default::default);

/// Guard of the in-process lock for one `(bucket, key)`.
pub(crate) struct KeyLockGuard {
	key: LockKey,
	guard: Option<tokio::sync::OwnedMutexGuard<()>>,
}

/// Takes the in-process lock for a key. Only serializes writers on this node.
pub(crate) async fn lock_key(bucket_id: Uuid, key: &str) -> KeyLockGuard {
	let lock_key = (bucket_id, key.to_string());

	// Clones are only made under the map lock, which lets `Drop` decide
	// whether the entry is still in use.
	let mutex = {
		let mut locks = KEY_LOCKS.lock().unwrap_or_else(|e| e.into_inner());
		locks
			.entry(lock_key.clone())
			.or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
			.clone()
	};

	KeyLockGuard {
		key: lock_key,
		guard: Some(mutex.lock_owned().await),
	}
}

impl Drop for KeyLockGuard {
	fn drop(&mut self) {
		// Release the lock (and its `Arc`) first; the map then holds the only
		// remaining reference unless another writer is waiting.
		drop(self.guard.take());

		let mut locks = KEY_LOCKS.lock().unwrap_or_else(|e| e.into_inner());
		if locks
			.get(&self.key)
			.is_some_and(|m| Arc::strong_count(m) == 1)
		{
			locks.remove(&self.key);
		}
	}
}

/// Inserts `object` into the object table, releasing `key_lock` only once the
/// insert has finished.
///
/// The insert runs in a separate task: if the client disconnects, the request
/// future is dropped, but the lock stays held until the write has either
/// completed or failed, so a concurrent conditional writer can never check the
/// precondition while this write is still in flight.
pub(crate) async fn insert_object(
	garage: &Arc<Garage>,
	object: Object,
	key_lock: Option<KeyLockGuard>,
) -> Result<(), Error> {
	let Some(key_lock) = key_lock else {
		garage.object_table.insert(&object).await?;
		return Ok(());
	};

	let garage = garage.clone();
	let commit = tokio::spawn(async move {
		let res = garage.object_table.insert(&object).await;
		drop(key_lock);
		res
	});

	commit
		.await
		.ok_or_internal_error("conditional write commit task failed")??;
	Ok(())
}

#[cfg(test)]
mod tests {
	use super::*;
	use garage_util::data::gen_uuid;

	fn version(ts: u64, state: ObjectVersionState) -> ObjectVersion {
		ObjectVersion {
			uuid: gen_uuid(),
			timestamp: ts,
			state,
		}
	}

	fn plaintext() -> ObjectVersionEncryption {
		ObjectVersionEncryption::Plaintext {
			inner: ObjectVersionMetaInner {
				headers: vec![],
				checksum: None,
				checksum_type: None,
			},
		}
	}

	fn data(ts: u64, etag: &str) -> ObjectVersion {
		version(
			ts,
			ObjectVersionState::Complete(ObjectVersionData::Inline(
				ObjectVersionMeta {
					encryption: plaintext(),
					size: 0,
					etag: etag.into(),
				},
				vec![],
			)),
		)
	}

	fn delete_marker(ts: u64) -> ObjectVersion {
		version(
			ts,
			ObjectVersionState::Complete(ObjectVersionData::DeleteMarker),
		)
	}

	fn uploading(ts: u64) -> ObjectVersion {
		version(
			ts,
			ObjectVersionState::Uploading {
				encryption: plaintext(),
				checksum_algorithm: None,
				multipart: false,
			},
		)
	}

	fn headers(if_match: Option<&str>, if_none_match: Option<&str>) -> HeaderMap {
		let mut h = HeaderMap::new();
		if let Some(v) = if_match {
			h.insert(IF_MATCH, v.parse().unwrap());
		}
		if let Some(v) = if_none_match {
			h.insert(IF_NONE_MATCH, v.parse().unwrap());
		}
		h
	}

	fn preconds(if_match: Option<&str>, if_none_match: Option<&str>) -> WritePreconditions {
		WritePreconditions::parse(&headers(if_match, if_none_match))
			.unwrap()
			.unwrap()
	}

	fn is_not_implemented(res: Result<Option<WritePreconditions>, Error>) -> bool {
		matches!(res, Err(Error::Common(CommonError::NotImplemented(_))))
	}

	#[test]
	fn no_headers_means_unconditional() {
		assert!(WritePreconditions::parse(&HeaderMap::new())
			.unwrap()
			.is_none());
	}

	#[test]
	fn if_none_match_rejects_values_other_than_star() {
		let res = WritePreconditions::parse(&headers(None, Some("\"abc\"")));
		assert!(is_not_implemented(res));
	}

	#[test]
	fn both_headers_are_not_implemented() {
		let res = WritePreconditions::parse(&headers(Some("\"abc\""), Some("*")));
		assert!(is_not_implemented(res));
	}

	#[test]
	fn empty_if_match_is_a_bad_request() {
		let res = WritePreconditions::parse(&headers(Some("\"\""), None));
		assert!(matches!(
			res,
			Err(Error::Common(CommonError::BadRequest(_)))
		));
	}

	#[test]
	fn if_none_match_star() {
		let p = preconds(None, Some("*"));
		let uuid = gen_uuid();
		assert!(p.check(None).is_ok());

		let deleted = Object::new(uuid, "k".into(), vec![data(1, "a"), delete_marker(2)]);
		assert!(p.check(Some(&deleted)).is_ok());

		// An in-progress upload is not a current version.
		let in_progress = Object::new(uuid, "k".into(), vec![uploading(1)]);
		assert!(p.check(Some(&in_progress)).is_ok());

		let existing = Object::new(uuid, "k".into(), vec![delete_marker(1), data(2, "a")]);
		assert!(matches!(
			p.check(Some(&existing)),
			Err(Error::PreconditionFailed)
		));

		let existing_while_uploading =
			Object::new(uuid, "k".into(), vec![data(1, "a"), uploading(2)]);
		assert!(matches!(
			p.check(Some(&existing_while_uploading)),
			Err(Error::PreconditionFailed)
		));
	}

	#[test]
	fn if_match() {
		let uuid = gen_uuid();
		let obj = Object::new(uuid, "k".into(), vec![data(1, "old"), data(2, "cur")]);

		// Quoted and unquoted forms are equivalent.
		assert!(preconds(Some("\"cur\""), None).check(Some(&obj)).is_ok());
		assert!(preconds(Some("cur"), None).check(Some(&obj)).is_ok());
		assert!(preconds(Some("x, \"cur\""), None).check(Some(&obj)).is_ok());
		assert!(preconds(Some("*"), None).check(Some(&obj)).is_ok());
		assert!(matches!(
			preconds(Some("\"old\""), None).check(Some(&obj)),
			Err(Error::PreconditionFailed)
		));

		// A missing or deleted key is reported as missing.
		assert!(matches!(
			preconds(Some("\"cur\""), None).check(None),
			Err(Error::NoSuchKey)
		));
		assert!(matches!(
			preconds(Some("*"), None).check(None),
			Err(Error::NoSuchKey)
		));
		let deleted = Object::new(uuid, "k".into(), vec![data(1, "cur"), delete_marker(2)]);
		assert!(matches!(
			preconds(Some("\"cur\""), None).check(Some(&deleted)),
			Err(Error::NoSuchKey)
		));
	}

	#[test]
	fn supersession_includes_delete_markers_and_uuid_order() {
		let uuid = gen_uuid();
		let ours = uploading(3);
		assert!(!current_version_supersedes(None, &ours));

		let older = Object::new(uuid, "k".into(), vec![data(1, "a"), ours.clone()]);
		assert!(!current_version_supersedes(Some(&older), &ours));

		let deleted_later = Object::new(uuid, "k".into(), vec![data(1, "a"), delete_marker(5)]);
		assert!(current_version_supersedes(Some(&deleted_later), &ours));

		// At an equal timestamp, the greater uuid wins.
		let mut same_ms = data(3, "b");
		same_ms.uuid = Uuid::from([0xff; 32]);
		let mut ours_low = ours.clone();
		ours_low.uuid = Uuid::from([0x00; 32]);
		let tie = Object::new(uuid, "k".into(), vec![same_ms]);
		assert!(current_version_supersedes(Some(&tie), &ours_low));
	}

	#[tokio::test]
	async fn key_lock_serializes_and_is_cleaned_up() {
		let bucket = gen_uuid();
		let g1 = lock_key(bucket, "k").await;
		let pending = tokio::spawn(async move { lock_key(bucket, "k").await });
		tokio::task::yield_now().await;
		assert!(!pending.is_finished());

		// A different key is not blocked.
		drop(lock_key(bucket, "other").await);

		drop(g1);
		let g2 = pending.await.unwrap();
		drop(g2);

		let locks = KEY_LOCKS.lock().unwrap();
		assert!(!locks.contains_key(&(bucket, "k".to_string())));
		assert!(!locks.contains_key(&(bucket, "other".to_string())));
	}
}
