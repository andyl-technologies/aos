//! Browser registry admission and exact file transfers through the shared engine.

use aos_hub_api::direct_upload::DirectCapabilitiesTarget;
use aos_hub_api::*;
use web_sys::File;

use crate::direct::model::operation_id;
use crate::direct::{checkpoint::Checkpoint, upload_target};
use crate::progress::{Phase, Progress};
use crate::publication::model::{
    AdmissionHead, AdmissionSeal, ValidatedInventory, next_chunk, publication_target,
    validate_progress,
};
use crate::publication::rules::format_manifest_admission_error;
use crate::transport::{ApiClient, direct_browser_now};

/// Begins or resumes the original publication using authenticated server policy.
///
/// # Errors
/// Refuses unknown policy, changed manifest/actor, failed private persistence or
/// missing admission acknowledgment; it never selects another byte route.
pub(crate) async fn begin(
    client: &ApiClient,
    mut request: BeginRegistryPublicationRequest,
) -> Result<RegistryPublication, String> {
    let Some(actor) = client
        .publication_actor()
        .await
        .map_err(|error| error.to_string())?
    else {
        return begin_through_hub(client, request).await;
    };
    let registry: GetRegistryResponse = client
        .call_publication(
            REGISTRY_SERVICE_GET_REGISTRY_PATH,
            &GetRegistryRequest {
                slug: request.registry.clone(),
            },
            &actor,
        )
        .await
        .map_err(|error| error.to_string())?;
    let registry = registry
        .registry
        .ok_or("The selected registry no longer exists")?;
    request.registry = registry.slug;
    let inventory = ValidatedInventory::new(std::mem::take(&mut request.objects))?;
    let key = format!(
        "publication-admission:{}",
        operation_id(
            "publication",
            &actor.0,
            &(&actor.1, &registry.stable_id, &request.generation),
        )?
    );
    let checkpoint = Checkpoint::open().await?;
    let retained = checkpoint.get::<AdmissionHead>(&key).await?;
    if request.parent_publication_id.is_empty() {
        if let Some(head) = &retained {
            request.parent_publication_id = head.begin.parent_publication_id.clone();
        } else {
            let ready: ListRegistryPublicationsResponse = client
                .call_publication(
                    PUBLISH_SERVICE_LIST_REGISTRY_PUBLICATIONS_PATH,
                    &ListRegistryPublicationsRequest {
                        registry: request.registry.clone(),
                        state: "ready".into(),
                        page_size: 1,
                        page_token: String::new(),
                    },
                    &actor,
                )
                .await
                .map_err(|error| error.to_string())?;
            if let Some(parent) = ready.publications.first() {
                request.parent_publication_id = parent.publication_id.clone();
            }
        }
    }
    let mut head = AdmissionHead {
        deployment: actor.0.clone(),
        principal: actor.1.clone(),
        begin: BeginRegistryPublicationManifestRequest {
            registry: request.registry,
            generation: request.generation,
            refs_digest: request.refs_digest,
            default_commit: request.default_commit,
            parent_publication_id: request.parent_publication_id,
            manifest_digest: inventory.digest().to_string(),
            object_count: inventory.len() as u32,
        },
        publication_id: retained
            .as_ref()
            .and_then(|head| head.publication_id.clone()),
        active_lease: retained.and_then(|head| head.active_lease),
    };
    head = checkpoint.put(&key, &head).await?;

    let now_secs = direct_browser_now()
        .ok()
        .and_then(|now| i64::try_from(now).ok())
        .unwrap_or_default();
    let (mut session, mut resumed_from_checkpoint) = match head.retained_session(now_secs) {
        Some(retained_session) => (retained_session, true),
        None => {
            let fresh = begin_manifest_session(client, &head, &actor).await?;
            head.validate_session(&fresh)?;
            head.record_session(&fresh);
            head = checkpoint.put(&key, &head).await?;
            (fresh, false)
        }
    };

    while session.admitted_object_count < session.object_count {
        let chunk = next_chunk(&head, &session, &inventory)?;
        // An authenticated Begin may renew a metadata lease. Keep every prior
        // exact Append record; renewal never changes its index, digest or source.
        let lease = operation_id("manifest-lease", &actor.0, &chunk.request.lease_token)?;
        let chunk_key = format!("{key}:chunk:{}:{lease}", chunk.request.chunk_index);
        let chunk = checkpoint.put(&chunk_key, &chunk).await?;
        let expected = session.admitted_object_count as usize + chunk.request.objects.len();
        let next = match client
            .call_publication::<_, RegistryPublicationManifestSession>(
                PUBLISH_SERVICE_APPEND_REGISTRY_PUBLICATION_MANIFEST_PATH,
                &chunk.request,
                &actor,
            )
            .await
        {
            Ok(next) => next,
            Err(_error) if resumed_from_checkpoint => {
                // The server may have expired or sealed the retained lease
                // between browser reloads; retry once through Begin.
                let fresh = begin_manifest_session(client, &head, &actor).await?;
                head.validate_session(&fresh)?;
                head.record_session(&fresh);
                head = checkpoint.put(&key, &head).await?;
                session = fresh;
                resumed_from_checkpoint = false;
                continue;
            }
            Err(error) => {
                return Err(format_manifest_admission_error(
                    &error.to_string(),
                    head.active_lease
                        .as_ref()
                        .map(|lease| lease.lease_expires_at),
                ));
            }
        };
        head.validate_session(&next)?;
        if next.admitted_object_count as usize != expected
            || next.next_chunk_index != session.next_chunk_index + 1
            || next.lease_token != session.lease_token
        {
            return Err("The Hub changed the original manifest page progress".into());
        }
        head.record_session(&next);
        head = checkpoint.put(&key, &head).await?;
        session = next;
    }
    let value = match seal_manifest_session(client, &checkpoint, &key, &actor, &session).await {
        Ok(value) => value,
        Err(_error) if resumed_from_checkpoint => {
            let fresh = begin_manifest_session(client, &head, &actor).await?;
            head.validate_session(&fresh)?;
            head.record_session(&fresh);
            head = checkpoint.put(&key, &head).await?;
            seal_manifest_session(client, &checkpoint, &key, &actor, &fresh).await?
        }
        Err(error) => {
            return Err(format_manifest_admission_error(
                &error,
                head.active_lease
                    .as_ref()
                    .map(|lease| lease.lease_expires_at),
            ));
        }
    };
    head.validate_publication(&value)?;
    Ok(value)
}

async fn begin_manifest_session(
    client: &ApiClient,
    head: &AdmissionHead,
    actor: &(String, String),
) -> Result<RegistryPublicationManifestSession, String> {
    client
        .call_publication(
            PUBLISH_SERVICE_BEGIN_REGISTRY_PUBLICATION_MANIFEST_PATH,
            &head.begin,
            actor,
        )
        .await
        .map_err(|error| {
            format_manifest_admission_error(
                &error.to_string(),
                head.active_lease
                    .as_ref()
                    .map(|lease| lease.lease_expires_at),
            )
        })
}

async fn seal_manifest_session(
    client: &ApiClient,
    checkpoint: &Checkpoint,
    key: &str,
    actor: &(String, String),
    session: &RegistryPublicationManifestSession,
) -> Result<RegistryPublication, String> {
    let seal = AdmissionSeal {
        actor: actor.clone(),
        request: SealRegistryPublicationManifestRequest {
            publication_id: session.publication_id.clone(),
            lease_token: session.lease_token.clone(),
        },
    };
    let lease = operation_id("manifest-lease", &actor.0, &seal.request.lease_token)?;
    let seal = checkpoint
        .put(&format!("{key}:seal:{lease}"), &seal)
        .await?;
    client
        .call_publication(
            PUBLISH_SERVICE_SEAL_REGISTRY_PUBLICATION_MANIFEST_PATH,
            &seal.request,
            &seal.actor,
        )
        .await
        .map_err(|error| error.to_string())
}

/// Begins or resumes on a Hub that receives the files itself.
///
/// The Hub recognizes a repeated generation, so starting again after a lost
/// reply returns the same publication.
async fn begin_through_hub(
    client: &ApiClient,
    mut request: BeginRegistryPublicationRequest,
) -> Result<RegistryPublication, String> {
    ValidatedInventory::new(request.objects.clone())?;

    if request.parent_publication_id.is_empty() {
        let recent: ListRegistryPublicationsResponse = client
            .call(
                PUBLISH_SERVICE_LIST_REGISTRY_PUBLICATIONS_PATH,
                &ListRegistryPublicationsRequest {
                    registry: request.registry.clone(),
                    state: String::new(),
                    page_size: 100,
                    page_token: String::new(),
                },
            )
            .await
            .map_err(|error| error.to_string())?;

        // A resumed generation keeps the parent it was started with, even if
        // another publication became current in the meantime.
        let resumed = recent
            .publications
            .iter()
            .find(|publication| publication.generation == request.generation);
        let current = recent
            .publications
            .iter()
            .find(|publication| publication.state == "ready");
        request.parent_publication_id = match (resumed, current) {
            (Some(original), _) => original.parent_publication_id.clone(),
            (None, Some(current)) => current.publication_id.clone(),
            (None, None) => String::new(),
        };
    }

    client
        .call(PUBLISH_SERVICE_BEGIN_REGISTRY_PUBLICATION_PATH, &request)
        .await
        .map_err(|error| error.to_string())
}

/// Uploads one declared file without making it visible.
///
/// The caller confirms the result with [`refresh`], which can cover many files.
///
/// # Errors
/// Refuses changed source/actor, failed durable progress, provider refusal or
/// unknown effects; original incomplete work remains available for resume.
pub(crate) async fn upload(
    client: &ApiClient,
    value: &RegistryPublication,
    object: &RegistryPublicationObject,
    file: File,
    progress: &Progress,
) -> Result<(), String> {
    let target = DirectCapabilitiesTarget::Publication {
        publication_id: value.publication_id.clone(),
    };
    if let Some(capabilities) = client
        .discover_upload(&target)
        .await
        .map_err(|error| error.to_string())?
    {
        let (target, phase, source) = publication_target(value, object)?;
        upload_target(
            client.clone(),
            capabilities,
            target,
            phase,
            file,
            Some(source),
            progress,
        )
        .await?;
        return Ok(());
    }

    if object.upload_url.is_empty() {
        return Err("This Hub offers no way to upload the selected file from a browser".into());
    }
    let size = object.byte_size.max(0) as u64;
    progress.report(Phase::Sending, 0, 1, 0, size);
    client
        .put_publication_object(&object.upload_url, &file, &progress.sending(0, 1, 0, size))
        .await
        .map_err(|error| error.to_string())
}

/// Reads the publication again and confirms that `uploaded` files are stored.
///
/// # Errors
/// Refuses another publication, a changed list of files, or a listed file the
/// Hub has not verified.
pub(crate) async fn refresh(
    client: &ApiClient,
    value: &RegistryPublication,
    uploaded: &[i64],
) -> Result<RegistryPublication, String> {
    let request = GetRegistryPublicationRequest {
        publication_id: value.publication_id.clone(),
    };
    let actor = client
        .publication_actor()
        .await
        .map_err(|error| error.to_string())?;
    let path = PUBLISH_SERVICE_GET_REGISTRY_PUBLICATION_PATH;
    let next = match actor {
        Some(actor) => client.call_publication(path, &request, &actor).await,
        None => client.call(path, &request).await,
    }
    .map_err(|error| error.to_string())?;

    validate_progress(value, &next, uploaded)?;
    Ok(next)
}
