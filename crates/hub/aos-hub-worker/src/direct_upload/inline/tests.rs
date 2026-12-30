//! Inline batch item selection, error mapping and Native exchange.

use std::cell::RefCell;

use aos_hub_db::direct_upload::*;
use aos_hub_db::storage_work::StorageWorkKey;

use super::super::batches::UnknownEffectRefusal;
use super::super::control::Transport;
use super::{control, plan};

const DEPLOYMENT: &str = "fixture-deployment";
const NOW: u64 = 1_800_000_000;
const ETAG: &str = "\"0123456789abcdef0123456789abcdef\"";

fn key() -> StorageWorkKey {
    StorageWorkKey::new("inline-native-storage-work-key-for-tests").unwrap()
}

fn guard_key() -> StorageWorkKey {
    StorageWorkKey::new("inline-physical-guard-key-for-worker-tests").unwrap()
}

fn admission(operation: char) -> DirectUploadAdmission {
    let mut admission =
        crate::direct_guard::fixture::reservation(DEPLOYMENT, "registry/refs/heads/main").admission;
    admission.session_id = format!("session-{operation}");
    admission.intent.client_operation_id = operation.to_string().repeat(64);
    admission.intent.dependency_phase = DirectDependencyPhase::Visibility;
    admission.logical_fingerprint = admission.fingerprint(DEPLOYMENT).unwrap();
    admission
}

fn session(admission: &DirectUploadAdmission) -> DirectSessionRef {
    DirectSessionRef {
        session_id: admission.session_id.clone(),
        logical_fingerprint: admission.logical_fingerprint.clone(),
    }
}

fn permission(admission: &DirectUploadAdmission) -> DirectSignedInlinePermission {
    DirectInlinePermission {
        deployment_id: DEPLOYMENT.into(),
        session: session(admission),
        client_operation_id: admission.intent.client_operation_id.clone(),
        admission_digest: direct_inline_admission_digest(admission).unwrap(),
        placement_id: admission.placements[0].placement_id,
        condition: DirectInlineCondition::Absent {},
        expires_at: WireInteger::new(NOW + 30),
    }
    .sign(&key())
    .unwrap()
}

fn receipt(admission: &DirectUploadAdmission) -> DirectSignedInlineReceipt {
    let permission = permission(admission);
    DirectInlineReceipt {
        deployment_id: DEPLOYMENT.into(),
        session: session(admission),
        admission_digest: permission.permission.admission_digest.clone(),
        placement_id: permission.permission.placement_id,
        operation_id: direct_inline_operation_id(
            &session(admission),
            permission.permission.placement_id,
        )
        .unwrap(),
        permission_digest: permission.digest().unwrap(),
        sha256: admission.intent.expected_sha256.clone(),
        byte_size: admission.intent.byte_size,
        final_etag: ETAG.into(),
        provider_version: Some("v1".into()),
    }
    .sign(&guard_key())
    .unwrap()
}

fn status(admission: &DirectUploadAdmission, state: DirectSessionState) -> DirectSessionStatus {
    DirectSessionStatus {
        session: session(admission),
        resource_version: WireInteger::new(1),
        intent: admission.intent.clone(),
        placements: admission
            .placements
            .iter()
            .map(|placement| placement.public_ref(DEPLOYMENT).unwrap())
            .collect(),
        state,
        parts: Vec::new(),
        next_cursor: None,
        outstanding_grants: false,
    }
}

fn reply() -> DirectInlineLogicalReply {
    DirectInlineLogicalReply {
        admissions: Vec::new(),
        permissions: Vec::new(),
        sessions: Vec::new(),
        errors: Vec::new(),
    }
}

fn context() -> DirectRequestContext {
    DirectRequestContext {
        deployment_id: DEPLOYMENT.into(),
        executor_public_origin: "https://direct.example".into(),
        public_authority: "hub.example".into(),
        request_nonce: "aa".repeat(32),
        request_body_sha256: "bb".repeat(32),
        public_method: "POST".into(),
        public_path: DIRECT_INLINE_PUBLIC_PATH.into(),
        issued_at: WireInteger::new(NOW),
        expires_at: WireInteger::new(NOW + 30),
        foreground: DirectForegroundBudget {
            invocation_id: "cc".repeat(32),
            issued_at: WireInteger::new(NOW),
            expires_at: WireInteger::new(NOW + 30),
        },
    }
}

fn code(response: &DirectUploadResponse, identity: &str) -> Option<DirectItemErrorCode> {
    response
        .errors
        .iter()
        .find(|error| error.item_id == identity)
        .map(|error| error.code)
}

#[test]
fn admits_only_items_with_exact_admissions_and_verified_permissions() {
    let admitted_item = admission('a');
    let changed = admission('b');
    let unsigned = admission('c');
    let absent = admission('d');
    let refused = admission('e');
    let committed = admission('f');

    let mut native = reply();
    native.admissions = vec![admitted_item.clone(), changed.clone(), unsigned.clone()];
    native.permissions = vec![permission(&admitted_item), permission(&changed)];
    native.sessions = vec![status(&committed, DirectSessionState::Committed)];
    native.errors = vec![DirectItemError {
        item_id: refused.intent.client_operation_id.clone(),
        code: DirectItemErrorCode::Unavailable,
    }];

    // The public declaration differs from what Native admitted.
    let mut declared_change = changed.intent.clone();
    declared_change.part_size = WireInteger::new(16 * 1024 * 1024);
    let intents = [
        &admitted_item.intent,
        &declared_change,
        &unsigned.intent,
        &absent.intent,
        &refused.intent,
        &committed.intent,
    ];
    let mut response = plan::response("12".repeat(32), &native.errors);
    let admitted = plan::admit(&intents, &native, &key(), DEPLOYMENT, NOW, &mut response);

    assert_eq!(admitted.len(), 1);
    assert_eq!(admitted[0].item, 0);
    assert_eq!(admitted[0].admission, &admitted_item);
    assert_eq!(admitted[0].permissions.len(), 1);
    for (operation, expected) in [
        (&changed, DirectItemErrorCode::Unavailable),
        (&unsigned, DirectItemErrorCode::Unavailable),
        (&absent, DirectItemErrorCode::Unavailable),
        (&refused, DirectItemErrorCode::Unavailable),
    ] {
        assert_eq!(
            code(&response, &operation.intent.client_operation_id),
            Some(expected)
        );
    }
    assert_eq!(response.errors.len(), 4);
    assert_eq!(response.sessions.len(), 1);
    assert_eq!(response.sessions[0].session, session(&committed));
}

#[test]
fn expired_or_foreign_permissions_refuse_the_item() {
    let item = admission('a');
    let mut native = reply();
    native.admissions = vec![item.clone()];
    native.permissions = vec![permission(&item)];

    for (deployment, now) in [(DEPLOYMENT, NOW + 30), ("other-deployment", NOW)] {
        let mut response = plan::response("12".repeat(32), &[]);
        let admitted = plan::admit(
            &[&item.intent],
            &native,
            &key(),
            deployment,
            now,
            &mut response,
        );
        assert!(admitted.is_empty());
        assert_eq!(
            code(&response, &item.intent.client_operation_id),
            Some(DirectItemErrorCode::Unavailable)
        );
    }

    // Two permissions for one placement are ambiguous and refused.
    native.permissions.push(permission(&item));
    let mut response = plan::response("12".repeat(32), &[]);
    assert!(
        plan::admit(
            &[&item.intent],
            &native,
            &key(),
            DEPLOYMENT,
            NOW,
            &mut response
        )
        .is_empty()
    );
}

#[test]
fn placement_outcomes_fold_to_the_most_severe_refusal() {
    use DirectItemErrorCode::{BlockedUnknown, StagedRequired, Unavailable};
    use plan::Outcome::{Applied, PreconditionFailed, Refused};

    let item = admission('a');
    assert_eq!(plan::fold(vec![Applied(receipt(&item))]).unwrap().len(), 1);
    assert_eq!(
        plan::fold(vec![Applied(receipt(&item)), PreconditionFailed]).unwrap_err(),
        StagedRequired
    );
    assert_eq!(
        plan::fold(vec![Refused(Unavailable), PreconditionFailed]).unwrap_err(),
        StagedRequired
    );
    assert_eq!(
        plan::fold(vec![
            PreconditionFailed,
            Refused(BlockedUnknown),
            Refused(Unavailable)
        ])
        .unwrap_err(),
        BlockedUnknown
    );
    assert_eq!(
        plan::fold(vec![Refused(Unavailable)]).unwrap_err(),
        Unavailable
    );
}

#[test]
fn guard_refusals_keep_their_unknown_classification() {
    let unknown = anyhow::Error::new(UnknownEffectRefusal).context("direct inline guard refused");
    let transient = anyhow::anyhow!("direct inline guard refused");

    assert!(matches!(
        plan::refused_by(&unknown),
        plan::Outcome::Refused(DirectItemErrorCode::BlockedUnknown)
    ));
    assert!(matches!(
        plan::refused_by(&transient),
        plan::Outcome::Refused(DirectItemErrorCode::Unavailable)
    ));
}

#[test]
fn commit_reply_settles_every_submitted_original() {
    let committed = admission('a');
    let native_refused = admission('b');
    let native_conflict = admission('d');
    let silent = admission('c');
    let committing =
        [&committed, &native_refused, &native_conflict, &silent].map(|item| plan::Committing {
            client_operation_id: &item.intent.client_operation_id,
            session_id: &item.session_id,
        });

    let mut native = reply();
    native.sessions = vec![status(&committed, DirectSessionState::Committed)];
    native.errors = vec![
        DirectItemError {
            item_id: native_refused.session_id.clone(),
            code: DirectItemErrorCode::Unavailable,
        },
        DirectItemError {
            item_id: native_conflict.session_id.clone(),
            code: DirectItemErrorCode::Conflict,
        },
    ];
    let mut response = plan::response("12".repeat(32), &[]);
    plan::settle(&committing, native, &mut response);

    assert_eq!(response.sessions.len(), 1);
    assert_eq!(code(&response, &native_refused.session_id), None);
    assert_eq!(
        code(&response, &native_refused.intent.client_operation_id),
        Some(DirectItemErrorCode::Unavailable)
    );
    assert_eq!(code(&response, &native_conflict.session_id), None);
    assert_eq!(
        code(&response, &native_conflict.intent.client_operation_id),
        Some(DirectItemErrorCode::Conflict)
    );
    assert_eq!(
        code(&response, &silent.intent.client_operation_id),
        Some(DirectItemErrorCode::Unavailable)
    );

    let encoded = plan::encode(&response).unwrap();
    let decoded: DirectUploadResponse = decode_direct_inline_control(&encoded).unwrap();
    assert_eq!(decoded, response);
}

#[test]
fn inline_public_error_status_propagates_auth_and_pre_effect_failures() {
    for status in [401_u16, 403] {
        let error = control::native_reply_status(status)
            .unwrap_err()
            .context(super::AuthorizeUnavailable);
        assert_eq!(super::public_error_status(&error).0, status);
    }

    for status in [409_u16, 429, 500, 503] {
        let error = control::native_reply_status(status)
            .unwrap_err()
            .context(super::AuthorizeUnavailable);
        assert_eq!(super::public_error_status(&error).0, 503);
    }

    let config_load = anyhow::anyhow!("config load timed out").context(super::AuthorizeUnavailable);
    assert_eq!(super::public_error_status(&config_load).0, 503);

    let invalid_body = anyhow::anyhow!("direct inline body hash differs");
    assert_eq!(super::public_error_status(&invalid_body).0, 409);
}

#[test]
fn reply_encoding_refuses_duplicates_and_grants() {
    let item = admission('a');
    let mut response = plan::response("12".repeat(32), &[]);
    response.sessions = vec![
        status(&item, DirectSessionState::Committed),
        status(&item, DirectSessionState::Committed),
    ];
    assert!(plan::encode(&response).is_err());

    let mut response = plan::response("not-a-digest".into(), &[]);
    plan::refuse(&mut response, "item", DirectItemErrorCode::StagedRequired);
    plan::refuse(&mut response, "item", DirectItemErrorCode::Unavailable);
    assert_eq!(response.errors.len(), 1);
    assert!(plan::encode(&response).is_err());
}

struct SignedReply {
    key: StorageWorkKey,
    context: DirectRequestContext,
    reply: DirectInlineLogicalReply,
    phases: RefCell<Vec<String>>,
}

#[async_trait::async_trait(?Send)]
impl Transport for SignedReply {
    async fn post(
        &self,
        phase: &str,
        signed: SignedDirectControl,
    ) -> anyhow::Result<SignedDirectControl> {
        self.phases.borrow_mut().push(phase.to_owned());
        verify_direct_inline_request(
            &key(),
            &signed.signature,
            &signed.body,
            DEPLOYMENT,
            "https://direct.example",
            NOW,
        )?;
        sign_direct_inline_reply(
            &self.key,
            &DirectInlineReplyEnvelope {
                context: self.context.clone(),
                reply: self.reply.clone(),
            },
        )
    }
}

#[tokio::test]
async fn exchange_authenticates_and_correlates_native_replies() {
    let item = admission('a');
    let mut native = reply();
    native.errors = vec![DirectItemError {
        item_id: item.intent.client_operation_id.clone(),
        code: DirectItemErrorCode::Unavailable,
    }];
    let request = || DirectInlineLogicalRequest::Authorize {
        intents: vec![item.intent.clone()],
    };

    let honest = SignedReply {
        key: key(),
        context: context(),
        reply: native.clone(),
        phases: RefCell::new(Vec::new()),
    };
    let received = control::exchange(&honest, &key(), &context(), request(), || Ok(NOW))
        .await
        .unwrap();
    assert_eq!(received, native);
    assert_eq!(*honest.phases.borrow(), ["inline-authorize"]);

    let forged = SignedReply {
        key: guard_key(),
        ..honest
    };
    assert!(
        control::exchange(&forged, &key(), &context(), request(), || Ok(NOW))
            .await
            .is_err()
    );

    let mut other = context();
    other.request_nonce = "dd".repeat(32);
    let uncorrelated = SignedReply {
        key: key(),
        context: other,
        reply: native,
        phases: RefCell::new(Vec::new()),
    };
    assert!(
        control::exchange(&uncorrelated, &key(), &context(), request(), || Ok(NOW))
            .await
            .is_err()
    );

    // A reply that arrives after the request window closes is refused.
    let late = std::cell::Cell::new(NOW);
    let clock = || {
        let now = late.get();
        late.set(NOW + 31);
        Ok(now)
    };
    let honest = SignedReply {
        key: key(),
        context: context(),
        reply: reply(),
        phases: RefCell::new(Vec::new()),
    };
    assert!(
        control::exchange(&honest, &key(), &context(), request(), clock)
            .await
            .is_err()
    );
}
