//! In-memory checkpoint store, control plane, and provider doubles for direct-upload tests.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::sync::{
    Mutex,
    atomic::{AtomicUsize, Ordering},
};

use futures_util::TryStreamExt as _;
use sha2::{Digest as _, Sha256};

use super::super::*;
use crate::direct_upload::{ProviderContext, ProviderError, provider::portable_part};

pub(super) type PartKey = (String, u64, u32);

pub(super) fn key(
    session: &DirectSessionRef,
    placement: &DirectPlacementRef,
    number: u32,
) -> PartKey {
    (
        session.session_id.clone(),
        placement.placement_id.get(),
        number,
    )
}

#[derive(Default)]
pub(super) struct Stored {
    pub(super) intents: BTreeMap<String, DirectUploadIntent>,
    pub(super) sessions: BTreeMap<String, DirectSessionStatus>,
    pub(super) attempts: BTreeMap<PartKey, u64>,
    pub(super) receipts: BTreeMap<PartKey, DirectPartReceipt>,
    pub(super) observed: BTreeMap<PartKey, DirectManifestPart>,
    pub(super) complete: BTreeMap<String, DirectCompleteRequest>,
}

#[derive(Default)]
pub(super) struct Store(pub(super) Mutex<Stored>);

#[async_trait]
impl DirectCheckpointStore for Store {
    async fn admit_intent(&self, intent: &DirectUploadIntent) -> Result<(), DirectClientError> {
        let mut state = self.0.lock().unwrap();
        if state
            .intents
            .get(&intent.client_operation_id)
            .is_some_and(|previous| previous != intent)
        {
            return Err(DirectClientError::Invalid);
        }
        state
            .intents
            .insert(intent.client_operation_id.clone(), intent.clone());
        Ok(())
    }

    async fn admit_session(&self, status: &DirectSessionStatus) -> Result<(), DirectClientError> {
        let mut state = self.0.lock().unwrap();
        if state
            .sessions
            .get(&status.session.session_id)
            .is_some_and(|previous| {
                previous.session != status.session
                    || previous.intent != status.intent
                    || previous.placements != status.placements
            })
        {
            return Err(DirectClientError::Invalid);
        }
        state
            .sessions
            .insert(status.session.session_id.clone(), status.clone());
        Ok(())
    }

    async fn admit_sessions_with_resume(
        &self,
        statuses: &[DirectSessionStatus],
    ) -> Result<Vec<bool>, DirectClientError> {
        let mut state = self.0.lock().unwrap();
        let mut sessions = state.sessions.clone();
        let mut retained = Vec::with_capacity(statuses.len());
        for status in statuses {
            let previous = sessions.get(&status.session.session_id);
            if previous.is_some_and(|previous| {
                previous.session != status.session
                    || previous.intent != status.intent
                    || previous.placements != status.placements
            }) {
                return Err(DirectClientError::Invalid);
            }
            retained.push(previous.is_some());
            sessions.insert(status.session.session_id.clone(), status.clone());
        }
        state.sessions = sessions;
        Ok(retained)
    }

    async fn grant_attempt(
        &self,
        session: &DirectSessionRef,
        placement: &DirectPlacementRef,
        number: u32,
        refresh: bool,
    ) -> Result<u64, DirectClientError> {
        let mut state = self.0.lock().unwrap();
        let counter = state
            .attempts
            .entry(key(session, placement, number))
            .or_insert(0);
        if refresh {
            *counter = counter
                .checked_add(1)
                .ok_or(DirectClientError::Checkpoint)?;
        }
        Ok(*counter)
    }

    async fn receipt(
        &self,
        session: &DirectSessionRef,
        placement: &DirectPlacementRef,
        number: u32,
    ) -> Result<Option<DirectPartReceipt>, DirectClientError> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .receipts
            .get(&key(session, placement, number))
            .cloned())
    }

    async fn record_receipt(&self, receipt: &DirectPartReceipt) -> Result<(), DirectClientError> {
        self.0.lock().unwrap().receipts.insert(
            key(
                &receipt.session,
                &receipt.placement,
                receipt.observed.part.part_number,
            ),
            receipt.clone(),
        );
        Ok(())
    }

    async fn record_server_part(
        &self,
        session: &DirectSessionRef,
        placement: &DirectPlacementRef,
        observed: &DirectManifestPart,
    ) -> Result<(), DirectClientError> {
        self.0.lock().unwrap().observed.insert(
            key(session, placement, observed.part.part_number),
            observed.clone(),
        );
        Ok(())
    }

    async fn observed_part(
        &self,
        session: &DirectSessionRef,
        placement: &DirectPlacementRef,
        number: u32,
    ) -> Result<Option<DirectManifestPart>, DirectClientError> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .observed
            .get(&key(session, placement, number))
            .cloned())
    }

    async fn admit_complete(
        &self,
        request: &DirectCompleteRequest,
    ) -> Result<DirectCompleteRequest, DirectClientError> {
        let mut state = self.0.lock().unwrap();
        if let Some(previous) = state.complete.get(&request.session.session_id) {
            if previous.session != request.session
                || previous.operation_id != request.operation_id
                || previous.manifests != request.manifests
            {
                return Err(DirectClientError::Invalid);
            }
            return Ok(previous.clone());
        }
        state
            .complete
            .insert(request.session.session_id.clone(), request.clone());
        Ok(request.clone())
    }

    async fn retained_complete(
        &self,
        session: &DirectSessionRef,
    ) -> Result<Option<DirectCompleteRequest>, DirectClientError> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .complete
            .get(&session.session_id)
            .cloned())
    }
}

pub(super) struct Server {
    pub(super) sessions: BTreeMap<String, DirectSessionStatus>,
    pub(super) observed: BTreeMap<PartKey, DirectManifestPart>,
    pub(super) grants: BTreeMap<String, DirectPartGrant>,
    pub(super) controls: Vec<DirectUploadRequest>,
    pub(super) fail_reports: usize,
    pub(super) pending_completions: usize,
    pub(super) pending_state: DirectSessionState,
    pub(super) blocked_begin: bool,
}

pub(super) struct Control {
    pub(super) state: Mutex<Server>,
    pub(super) placements: Vec<DirectPlacementRef>,
}

impl Control {
    pub(super) fn new(placements: Vec<DirectPlacementRef>) -> Self {
        Self {
            placements,
            state: Mutex::new(Server {
                sessions: BTreeMap::new(),
                observed: BTreeMap::new(),
                grants: BTreeMap::new(),
                controls: Vec::new(),
                fail_reports: 0,
                pending_completions: 0,
                pending_state: DirectSessionState::CompletingStaging,
                blocked_begin: false,
            }),
        }
    }
}

fn fixture_session_key(session: &DirectSessionRef) -> &str {
    session.session_id.strip_prefix("session-").unwrap()
}

#[async_trait]
impl DirectUploadControl for Control {
    async fn execute(
        &self,
        request: &DirectUploadRequest,
    ) -> Result<DirectUploadResponse, DirectClientError> {
        let mut state = self.state.lock().unwrap();
        state.controls.push(request.clone());
        let mut response = DirectUploadResponse {
            operation_id: helpers::request_operation(request).into(),
            sessions: Vec::new(),
            grants: Vec::new(),
            errors: Vec::new(),
        };
        match request {
            DirectUploadRequest::BeginBatch(batch) => {
                let blocked = state.blocked_begin;
                for intent in &batch.items {
                    let status = state
                        .sessions
                        .entry(intent.client_operation_id.clone())
                        .or_insert_with(|| DirectSessionStatus {
                            session: DirectSessionRef {
                                session_id: format!("session-{}", intent.client_operation_id),
                                logical_fingerprint: intent.fingerprint().unwrap(),
                            },
                            resource_version: WireInteger::new(1),
                            intent: intent.clone(),
                            placements: self.placements.clone(),
                            state: if blocked {
                                DirectSessionState::BlockedUnknown
                            } else {
                                DirectSessionState::Active
                            },
                            parts: Vec::new(),
                            next_cursor: None,
                            outstanding_grants: false,
                        });
                    response.sessions.push(status.clone());
                }
            }
            DirectUploadRequest::StatusBatch(batch) => {
                for query in &batch.items {
                    let mut status = state
                        .sessions
                        .get(fixture_session_key(&query.session))
                        .unwrap()
                        .clone();
                    status.parts.clear();
                    status.next_cursor = None;
                    let after = query
                        .after
                        .as_ref()
                        .map(|cursor| (cursor.placement.placement_id.get(), cursor.part_number))
                        .unwrap_or((0, 0));
                    let matching: Vec<_> = state
                        .observed
                        .iter()
                        .filter(|((session, placement, number), _)| {
                            session == &query.session.session_id && (*placement, *number) > after
                        })
                        .collect();
                    for ((_, placement_id, number), observed) in
                        matching.iter().take(query.maximum_parts as usize)
                    {
                        status.parts.push(DirectPartStatus {
                            placement: self
                                .placements
                                .iter()
                                .find(|placement| placement.placement_id.get() == *placement_id)
                                .unwrap()
                                .clone(),
                            part_number: *number,
                            observed: Some((*observed).clone()),
                            pending_operation_id: None,
                            unknown: false,
                        });
                    }
                    if matching.len() > query.maximum_parts as usize {
                        let last = status.parts.last().unwrap();
                        status.next_cursor = Some(DirectPartCursor {
                            placement: last.placement.clone(),
                            part_number: last.part_number,
                        });
                    }
                    response.sessions.push(status);
                }
            }
            DirectUploadRequest::GrantPartsBatch(batch) => {
                for item in &batch.items {
                    let grant = state
                        .grants
                        .entry(item.operation_id.clone())
                        .or_insert_with(|| DirectPartGrant {
                            session_id: item.session.session_id.clone(),
                            logical_fingerprint: item.session.logical_fingerprint.clone(),
                            placement: item.placement.clone(),
                            grant_id: item.operation_id.clone(),
                            grant_revision: WireInteger::new(1),
                            part: item.part.clone(),
                            method: "PUT".into(),
                            url: "https://provider.invalid/stage?X-Amz-Signature=bearer-canary"
                                .into(),
                            required_headers: Vec::new(),
                            expires_at: WireInteger::new(1),
                        });
                    response.grants.push(grant.clone());
                }
            }
            DirectUploadRequest::ReportPartsBatch(batch) => {
                if state.fail_reports > 0 {
                    state.fail_reports -= 1;
                    return Err(DirectClientError::ControlUnavailable);
                }
                for item in &batch.items {
                    let grant = state.grants.get(&item.grant_id).unwrap();
                    assert_eq!(grant.part, item.observed.part);
                    assert_eq!(grant.placement, item.placement);
                    state.observed.insert(
                        key(
                            &item.session,
                            &item.placement,
                            item.observed.part.part_number,
                        ),
                        item.observed.clone(),
                    );
                }
            }
            DirectUploadRequest::CompleteBatch(batch) => {
                for item in &batch.items {
                    let status = state
                        .sessions
                        .get(fixture_session_key(&item.session))
                        .unwrap()
                        .clone();
                    for manifest in &item.manifests {
                        let mut hash =
                            DirectManifestHasher::new(&status.intent, &manifest.placement).unwrap();
                        for number in 1..=manifest.part_count {
                            hash.push(
                                state
                                    .observed
                                    .get(&key(&item.session, &manifest.placement, number))
                                    .unwrap(),
                            )
                            .unwrap();
                        }
                        assert_eq!(hash.finish().unwrap(), manifest.manifest_digest);
                    }
                    let pending_state = state.pending_state;
                    let pending = state.pending_completions > 0;
                    state.pending_completions = state.pending_completions.saturating_sub(1);
                    let current = state
                        .sessions
                        .get_mut(fixture_session_key(&item.session))
                        .unwrap();
                    current.state = if pending {
                        pending_state
                    } else {
                        DirectSessionState::StagedVerified
                    };
                    current.resource_version = WireInteger::new(2);
                    response.sessions.push(current.clone());
                }
            }
            DirectUploadRequest::Abort(_) => {
                panic!("client must not invent an abort after transport failure")
            }
        }
        Ok(response)
    }
}

#[derive(Default)]
pub(super) struct Provider {
    pub(super) active: AtomicUsize,
    pub(super) maximum: AtomicUsize,
    pub(super) attempts: AtomicUsize,
    pub(super) bytes: AtomicUsize,
    pub(super) deny_first: AtomicUsize,
    pub(super) unavailable_first: AtomicUsize,
}

#[async_trait]
impl DirectPartTransport for Provider {
    async fn send_part(
        &self,
        context: &ProviderContext,
        source: &PartSource,
        grant: &DirectPartGrant,
    ) -> Result<DirectManifestPart, ProviderError> {
        self.attempts.fetch_add(1, Ordering::SeqCst);
        if self
            .deny_first
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |remaining| {
                remaining.checked_sub(1)
            })
            .is_ok()
        {
            return Err(ProviderError::Expired);
        }
        if self
            .unavailable_first
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |remaining| {
                remaining.checked_sub(1)
            })
            .is_ok()
        {
            return Err(ProviderError::Unavailable);
        }
        assert_eq!(grant.placement, context.placement);
        assert_eq!(grant.part, portable_part(source));
        let active = self.active.fetch_add(1, Ordering::SeqCst) + 1;
        self.maximum.fetch_max(active, Ordering::SeqCst);
        tokio::task::yield_now().await;
        let mut body = source.stream();
        let mut hash = Sha256::new();
        let mut length = 0;
        while let Some(chunk) = body.try_next().await.map_err(|_| ProviderError::Rejected)? {
            assert!(chunk.len() <= crate::direct_upload::SOURCE_CHUNK_BYTES);
            hash.update(&chunk);
            length += chunk.len();
            tokio::task::yield_now().await;
        }
        self.active.fetch_sub(1, Ordering::SeqCst);
        assert_eq!(length as u64, grant.part.byte_size.get());
        assert_eq!(hex::encode(hash.finalize()), grant.part.sha256);
        self.bytes.fetch_add(length, Ordering::SeqCst);
        Ok(DirectManifestPart {
            part: grant.part.clone(),
            etag: format!("\"{}\"", grant.part.sha256),
        })
    }
}

pub(super) fn placements(count: u64) -> Vec<DirectPlacementRef> {
    (1..=count)
        .map(|id| DirectPlacementRef {
            placement_id: WireInteger::new(id),
            placement_fingerprint: format!("{id:064x}"),
            placement_resource_version: WireInteger::new(1),
            write_spec_version: WireInteger::new(1),
            binding_id: WireInteger::new(id),
            binding_resource_version: WireInteger::new(1),
            binding_write_revision: WireInteger::new(1),
            profile_fingerprint: format!("{id:064x}"),
            private_policy_digest: "a3".repeat(32),
            checksum_algorithm: if id % 2 == 0 {
                DirectChecksumAlgorithm::Sha256
            } else {
                DirectChecksumAlgorithm::Md5
            },
        })
        .collect()
}

pub(super) fn discovery(destinations: &[DirectPlacementRef]) -> DirectUploadCapabilities {
    DirectUploadCapabilities {
        target: DirectCapabilitiesTarget::Publication {
            publication_id: "publication".into(),
        },
        requested_delivery_url: None,
        deployment_id: "deployment-test".into(),
        principal_id: "df".repeat(32),
        version: 1,
        capability: DIRECT_UPLOAD_CAPABILITY.into(),
        transfer_mode: DirectAdvertisedTransferMode::DirectRequired,
        config_generation: WireInteger::new(1),
        valid_until: WireInteger::new(u64::MAX),
        maximum_control_bytes: MAX_DIRECT_CONTROL_BYTES as u32,
        maximum_batch_items: MAX_DIRECT_BATCH_ITEMS as u32,
        maximum_batch_parts: MAX_DIRECT_BATCH_PARTS as u32,
        maximum_inline_items: 0,
        maximum_inline_object_bytes: WireInteger::new(0),
        maximum_object_bytes: WireInteger::new(MAX_DIRECT_OBJECT_BYTES),
        minimum_object_bytes: WireInteger::new(0),
        minimum_part_bytes: WireInteger::new(MIN_DIRECT_PART_BYTES),
        maximum_part_bytes: WireInteger::new(MAX_DIRECT_PART_BYTES),
        profiles: destinations
            .iter()
            .map(|placement| DirectProviderProfile {
                placement_id: placement.placement_id,
                placement_resource_version: placement.placement_resource_version,
                write_spec_version: placement.write_spec_version,
                binding_id: placement.binding_id,
                binding_resource_version: placement.binding_resource_version,
                binding_write_revision: placement.binding_write_revision,
                checksum_algorithm: placement.checksum_algorithm,
                provider_origin: "https://provider.invalid".into(),
                profile_fingerprint: placement.profile_fingerprint.clone(),
                private_policy_digest: placement.private_policy_digest.clone(),
            })
            .collect(),
    }
}

pub(super) async fn objects(
    count: usize,
    bytes: &[u8],
    destinations: &[DirectPlacementRef],
    start: usize,
) -> Vec<DirectUploadObject> {
    let mut file = tempfile::tempfile().unwrap();
    file.write_all(bytes).unwrap();
    let source = AdmittedSource::admit(
        file,
        bytes.len() as u64,
        &hex::encode(Sha256::digest(bytes)),
        8 * 1024 * 1024,
    )
    .await
    .unwrap();
    (start..start + count)
        .map(|index| DirectUploadObject {
            source: source.clone(),
            placements: destinations.to_vec(),
            discovery: discovery(destinations),
            intent: DirectUploadIntent {
                version: 1,
                client_operation_id: format!("{:064x}", index + 1),
                target: DirectUploadTarget::PublicationObject {
                    publication_id: "publication".into(),
                    surface_object_id: WireInteger::new(index as u64 + 1),
                    path: format!("object-{index}.narinfo"),
                },
                expected_sha256: source.sha256().into(),
                byte_size: WireInteger::new(bytes.len() as u64),
                part_size: WireInteger::new(source.part_size()),
                dependency_phase: DirectDependencyPhase::LeafMetadata,
                transfer_mode: DirectTransferMode::DirectRequired,
            },
        })
        .collect()
}
