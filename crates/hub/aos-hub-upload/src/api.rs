//! The interface the page's script uses.
//!
//! Methods return promises. A rejected promise carries an `Error` whose `name`
//! says what to do next:
//!
//! ```text
//! SignedOut    ask the person to sign in again; progress is kept
//! Unreachable  wait for the connection and repeat the call
//! Paused       the transfer was paused by this page
//! Refused      show the message; repeating the call may or may not help
//! ```
//!
//! Structured results are JSON text, so the script never holds engine objects
//! it would have to free.

use std::cell::RefCell;
use std::future::Future;
use std::rc::Rc;

use aos_hub_api::direct_upload::{DirectCapabilitiesTarget, DirectUploadTarget};
use aos_hub_api::{
    AbortRegistryPublicationRequest, BeginRegistryPublicationRequest,
    CommitRegistryPublicationRequest, GetRegistryPublicationRequest,
    PUBLISH_SERVICE_ABORT_REGISTRY_PUBLICATION_PATH,
    PUBLISH_SERVICE_COMMIT_REGISTRY_PUBLICATION_PATH,
    PUBLISH_SERVICE_GET_REGISTRY_PUBLICATION_PATH, RegistryPublication,
};
use futures::channel::oneshot;
use futures::future::{AbortHandle, AbortRegistration};
use js_sys::{Array, Error, Function, JsString, Object, Promise, Reflect};
use serde_json::json;
use wasm_bindgen::prelude::wasm_bindgen;
use wasm_bindgen::{JsCast as _, JsValue};
use wasm_bindgen_futures::{JsFuture, future_to_promise};
use web_sys::File;

use crate::cache::paths;
use crate::cache::transfer::{self, PartialUploads};
use crate::direct::checkpoint::Checkpoint;
use crate::direct::{lifecycle, lifecycle_model, source};
use crate::progress::{Phase, Progress};
use crate::publication::surface::{self, PathUse, SurfaceFile};
use crate::publication::{admission, rules};
use crate::transport::{ApiClient, Fault};

fn failure(name: &str, message: &str) -> JsValue {
    let error = Error::new(message);
    error.set_name(name);
    error.into()
}

fn refused(message: impl AsRef<str>) -> JsValue {
    failure("Refused", message.as_ref())
}

fn explain(client: &ApiClient, message: String) -> JsValue {
    match client.fault() {
        Some(Fault::SignedOut) => failure("SignedOut", "You are signed out."),
        Some(Fault::Unreachable) => failure("Unreachable", &message),
        None => refused(message),
    }
}

/// Runs one Hub conversation and names its failure for the script.
fn promise<T, F>(client: ApiClient, work: impl FnOnce(ApiClient) -> F) -> Promise
where
    T: Into<JsValue>,
    F: Future<Output = Result<T, String>> + 'static,
{
    let running = work(client.clone());
    future_to_promise(async move {
        running
            .await
            .map(Into::into)
            .map_err(|message| explain(&client, message))
    })
}

fn reporter(receive: Function) -> Progress {
    Progress::new(move |seen| {
        let values = Object::new();
        for (name, value) in [
            ("phase", JsValue::from_str(seen.phase.key())),
            ("bytesDone", JsValue::from_f64(seen.bytes_done as f64)),
            ("bytesTotal", JsValue::from_f64(seen.bytes_total as f64)),
            ("partsDone", seen.parts_done.into()),
            ("partsTotal", seen.parts_total.into()),
        ] {
            // Setting a plain property on a new object cannot fail.
            let _ = Reflect::set(&values, &name.into(), &value);
        }
        // Progress is only shown. A failing listener must not stop the bytes.
        let _ = receive.call1(&JsValue::NULL, &values);
    })
}

/// Returns where a chosen file belongs in a binary cache.
///
/// # Errors
///
/// Rejects files a cache cannot hold, with the reason.
#[wasm_bindgen(js_name = cachePath)]
pub fn cache_path(name: &str) -> Result<String, JsValue> {
    paths::cache_path(name).map_err(refused)
}

/// Checks a `.narinfo` file and returns the archive it describes.
///
/// # Errors
///
/// Rejects incomplete or mismatched descriptions, with the reason.
#[wasm_bindgen(js_name = describedArchive)]
pub fn described_archive(path: &str, text: &str) -> Result<String, JsValue> {
    paths::described_archive(path, text).map_err(refused)
}

/// Finds the registry's root prefix among the paths of a chosen folder.
#[wasm_bindgen(js_name = registryRoot)]
#[must_use]
pub fn registry_root(paths: &Array) -> Option<String> {
    let paths: Vec<String> = paths.iter().filter_map(|path| path.as_string()).collect();
    surface::root_prefix(paths.iter().map(String::as_str))
}

/// Returns whether a path of a registry folder is published or left out.
///
/// # Errors
///
/// Rejects paths that do not belong to a registry, with the reason.
#[wasm_bindgen(js_name = registryPathIncluded)]
pub fn registry_path_included(path: &str) -> Result<bool, JsValue> {
    match surface::classify(path) {
        PathUse::Publish => Ok(true),
        PathUse::Skip => Ok(false),
        PathUse::Refuse(reason) => Err(refused(reason)),
    }
}

struct Ownership {
    registration: AbortRegistration,
    stopped: oneshot::Sender<()>,
}

/// Owns one running transfer, so the page can pause it.
#[wasm_bindgen]
pub struct Transfer {
    handle: AbortHandle,
    pending: RefCell<Option<Ownership>>,
    stopped: RefCell<Option<oneshot::Receiver<()>>>,
}

#[wasm_bindgen]
impl Transfer {
    /// Creates a handle for one transfer. Each handle is used once.
    #[wasm_bindgen(constructor)]
    #[must_use]
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        let (handle, registration) = AbortHandle::new_pair();
        let (sender, receiver) = oneshot::channel();
        Self {
            handle,
            pending: RefCell::new(Some(Ownership {
                registration,
                stopped: sender,
            })),
            stopped: RefCell::new(Some(receiver)),
        }
    }

    /// Stops sending from this page and resolves once nothing is in flight.
    ///
    /// Progress the Hub or storage confirmed stays available to continue.
    pub fn pause(&self) -> Promise {
        self.handle.abort();
        // Without a started transfer nobody would ever confirm.
        drop(self.pending.borrow_mut().take());
        let stopped = self.stopped.borrow_mut().take();
        future_to_promise(async move {
            if let Some(stopped) = stopped {
                // A dropped sender also means the transfer no longer exists.
                let _ = stopped.await;
            }
            Ok(JsValue::UNDEFINED)
        })
    }

    fn run<T, F>(&self, client: ApiClient, work: F) -> Promise
    where
        T: Into<JsValue> + 'static,
        F: Future<Output = Result<T, String>> + 'static,
    {
        let ownership = self.pending.borrow_mut().take();
        future_to_promise(async move {
            let Some(ownership) = ownership else {
                return Err(failure("Paused", "The upload is paused."));
            };
            match lifecycle_model::run_owned(work, ownership.registration, ownership.stopped).await
            {
                Ok(result) => result
                    .map(Into::into)
                    .map_err(|message| explain(&client, message)),
                Err(_) => Err(failure("Paused", "The upload is paused.")),
            }
        })
    }
}

async fn sign_in(csrf: &str) -> Result<ApiClient, JsValue> {
    use crate::transport::TransportError;

    ApiClient::from_browser_session(csrf)
        .await
        .map_err(|error| match error {
            TransportError::SessionExpired | TransportError::Http { status: 401, .. } => {
                failure("SignedOut", "You are signed out.")
            }
            TransportError::Unreachable => failure("Unreachable", &error.to_string()),
            other => refused(other.to_string()),
        })
}

/// One signed-in upload session of a page.
#[wasm_bindgen]
pub struct Engine {
    client: RefCell<ApiClient>,
    partial: PartialUploads,
}

#[wasm_bindgen]
impl Engine {
    /// Signs in with the page's CSRF proof.
    ///
    /// # Errors
    ///
    /// Rejects when nobody is signed in or the Hub cannot be reached.
    pub async fn connect(csrf: String) -> Result<Engine, JsValue> {
        Ok(Engine {
            client: RefCell::new(sign_in(&csrf).await?),
            partial: PartialUploads::default(),
        })
    }

    /// Continues with a new session after the earlier one ended.
    ///
    /// Partly sent files stay known. Open publications keep their old session,
    /// so reopen them with [`Engine::open_publication`].
    pub async fn reconnect(&self, csrf: String) -> Result<(), JsValue> {
        let client = sign_in(&csrf).await?;
        *self.client.borrow_mut() = client;
        Ok(())
    }

    fn transfer_client(&self) -> ApiClient {
        self.client.borrow().for_transfer()
    }

    /// Resolves to whether cache uploads survive closing the page.
    #[wasm_bindgen(js_name = keepsCacheProgress)]
    pub fn keeps_cache_progress(&self, cache_id: String) -> Promise {
        promise(self.transfer_client(), |client| async move {
            client
                .discover_upload(&DirectCapabilitiesTarget::Cache { cache_id })
                .await
                .map(|capabilities| capabilities.is_some())
                .map_err(|error| error.to_string())
        })
    }

    /// Uploads one file into a cache, continuing earlier progress.
    #[wasm_bindgen(js_name = uploadCacheObject)]
    pub fn upload_cache_object(
        &self,
        transfer: &Transfer,
        cache_id: String,
        path: String,
        file: File,
        on_progress: Function,
    ) -> Promise {
        let client = self.transfer_client();
        let partial = self.partial.clone();
        let progress = reporter(on_progress);
        transfer.run(client.clone(), async move {
            transfer::upload(&client, &partial, cache_id, path, file, &progress)
                .await
                .map(|()| JsValue::UNDEFINED)
        })
    }

    /// Lists unfinished uploads this browser remembers for one cache.
    ///
    /// Resolves to `[{"path", "bytes", "sha256"}]`.
    #[wasm_bindgen(js_name = savedCacheUploads)]
    pub fn saved_cache_uploads(&self, cache_id: String) -> Promise {
        promise(self.transfer_client(), |_| async move {
            let heads = Checkpoint::open()
                .await?
                .list_active_cache_heads(&cache_id)
                .await?;
            let saved: Vec<_> = heads
                .into_iter()
                .filter_map(|head| match head.intent.target {
                    DirectUploadTarget::CacheObject { path, .. } => Some(json!({
                        "path": path,
                        "bytes": head.intent.byte_size.get(),
                        "sha256": head.intent.expected_sha256,
                    })),
                    _ => None,
                })
                .collect();
            Ok(serde_json::Value::from(saved).to_string())
        })
    }

    /// Asks the Hub about one remembered upload.
    ///
    /// Resolves to `{"finished", "message", "bytes", "sha256"}`. A finished upload can be
    /// forgotten with [`Engine::forget_cache_upload`].
    #[wasm_bindgen(js_name = inspectCacheUpload)]
    pub fn inspect_cache_upload(&self, cache_id: String, path: String) -> Promise {
        promise(self.transfer_client(), |client| async move {
            lifecycle::inspect(client, cache_id, path)
                .await
                .map(observation)
        })
    }

    /// Cancels an upload and discards what was sent for it.
    ///
    /// Call it only after [`Transfer::pause`] has resolved. `saved` says
    /// whether this browser remembers the upload.
    #[wasm_bindgen(js_name = cancelCacheUpload)]
    pub fn cancel_cache_upload(&self, cache_id: String, path: String, saved: bool) -> Promise {
        let partial = self.partial.clone();
        promise(self.transfer_client(), |client| async move {
            if saved {
                let seen = lifecycle::abort(client.clone(), cache_id.clone(), path.clone()).await?;
                if seen.can_start_new {
                    lifecycle::start_new(client, cache_id, path).await?;
                }
                return Ok(observation(seen));
            }
            transfer::discard(&client, &partial, &cache_id, &path).await;
            Ok(json!({ "finished": true, "message": "" }).to_string())
        })
    }

    /// Forgets a finished upload, so another file can use its path.
    #[wasm_bindgen(js_name = forgetCacheUpload)]
    pub fn forget_cache_upload(&self, cache_id: String, path: String) -> Promise {
        promise(self.transfer_client(), |client| async move {
            lifecycle::start_new(client, cache_id, path)
                .await
                .map(|()| JsValue::UNDEFINED)
        })
    }

    /// Reads a registry folder and describes it as one publication.
    ///
    /// `paths` and `files` have the same order, and the paths are relative to
    /// the registry's root. Resolves to the publication's JSON description.
    #[wasm_bindgen(js_name = describeRegistry)]
    pub fn describe_registry(
        &self,
        transfer: &Transfer,
        registry: String,
        paths: Array,
        files: Array,
        on_progress: Function,
    ) -> Promise {
        let progress = reporter(on_progress);
        transfer.run(self.transfer_client(), async move {
            describe_folder(&registry, &paths, &files, &progress).await
        })
    }

    /// Starts a publication, or continues the one with the same files.
    #[wasm_bindgen(js_name = beginPublication)]
    pub async fn begin_publication(
        &self,
        registry: String,
        description: String,
    ) -> Result<Publication, JsValue> {
        let request: BeginRegistryPublicationRequest =
            serde_json::from_str(&description).map_err(|error| {
                refused(format!(
                    "This isn't a publication description the Hub understands: {error}"
                ))
            })?;
        if request.registry != registry {
            return Err(refused(format!(
                "This description is for {}, not {registry}.",
                request.registry
            )));
        }

        let client = self.transfer_client();
        match admission::begin(&client, request).await {
            Ok(value) => Ok(Publication::new(client.clone(), value)),
            Err(message) => Err(explain(&client, message)),
        }
    }

    /// Opens an existing publication to finish or cancel it.
    #[wasm_bindgen(js_name = openPublication)]
    pub async fn open_publication(&self, publication_id: String) -> Result<Publication, JsValue> {
        let client = self.transfer_client();
        client
            .call(
                PUBLISH_SERVICE_GET_REGISTRY_PUBLICATION_PATH,
                &GetRegistryPublicationRequest { publication_id },
            )
            .await
            .map(|value| Publication::new(client.clone(), value))
            .map_err(|error| explain(&client, error.to_string()))
    }
}

fn observation(seen: lifecycle::Observation) -> String {
    let (sha256, bytes) = seen.source.unzip();
    json!({
        "finished": seen.can_start_new,
        "message": seen.message,
        "bytes": bytes,
        "sha256": sha256,
    })
    .to_string()
}

async fn describe_folder(
    registry: &str,
    paths: &Array,
    files: &Array,
    progress: &Progress,
) -> Result<String, String> {
    let changed = "The browser could not read the chosen folder. Choose it again.";
    let mut chosen = Vec::with_capacity(files.length() as usize);
    let mut total = 0_u64;
    for (path, file) in paths.iter().zip(files.iter()) {
        let path = path.as_string().ok_or(changed)?;
        let file: File = file.dyn_into().map_err(|_| changed)?;
        total = total.saturating_add(source::file_size(&file)?);
        chosen.push((path, file));
    }

    let mut read = 0_u64;
    let mut refs = None;
    let mut head = None;
    let mut described = Vec::with_capacity(chosen.len());
    for (path, file) in chosen {
        let byte_size = source::file_size(&file)?;
        let (sha256, _) = source::inspect(&file, |bytes| {
            progress.report(Phase::Checking, 0, 0, read.saturating_add(bytes), total);
        })
        .await?;
        read = read.saturating_add(byte_size);
        progress.report(Phase::Checking, 0, 0, read, total);

        match path.as_str() {
            "info/refs" => refs = Some(small_file(&file, surface::MAX_REFS_BYTES).await?),
            "HEAD" => head = Some(small_file(&file, surface::MAX_HEAD_BYTES).await?),
            _ => {}
        }
        described.push(SurfaceFile {
            path,
            sha256,
            byte_size,
        });
    }

    let missing = "The folder has no HEAD or info/refs file. Choose a registry prepared with apr.";
    let request = surface::describe(
        registry,
        described,
        &refs.ok_or(missing)?,
        &head.ok_or(missing)?,
    )?;
    serde_json::to_string(&request).map_err(|error| error.to_string())
}

async fn small_file(file: &File, limit: u64) -> Result<Vec<u8>, String> {
    if source::file_size(file)? > limit {
        return Err(format!(
            "{} is too large to be part of a registry.",
            file.name()
        ));
    }
    let contents = JsFuture::from(file.array_buffer())
        .await
        .map_err(|_| "The browser could not read the chosen folder.".to_string())?;
    Ok(js_sys::Uint8Array::new(&contents).to_vec())
}

/// One publication this page is working on.
#[wasm_bindgen]
pub struct Publication {
    client: ApiClient,
    current: Rc<RefCell<RegistryPublication>>,
}

#[wasm_bindgen]
impl Publication {
    fn new(client: ApiClient, value: RegistryPublication) -> Self {
        Self {
            client,
            current: Rc::new(RefCell::new(value)),
        }
    }

    /// Describes the publication as JSON.
    ///
    /// `pending` lists files the Hub accepts now. Files that make the new
    /// version visible appear there only after every other file is stored.
    pub fn describe(&self) -> JsString {
        let value = self.current.borrow();
        let pending: Vec<_> = value
            .objects
            .iter()
            .filter(|object| rules::publication_object_upload_available(&value, object))
            .map(|object| {
                json!({
                    "id": object.object_id,
                    "path": object.path,
                    "bytes": object.byte_size,
                    "pointer": object.kind == "mutable_pointer",
                })
            })
            .collect();
        let placements: Vec<_> = value
            .placements
            .iter()
            .map(|placement| {
                json!({
                    "name": placement.name,
                    "required": placement.required,
                    "state": placement.state,
                })
            })
            .collect();
        json!({
            "id": value.publication_id,
            "registry": value.registry,
            "state": value.state,
            "generation": value.generation,
            "manifestDigest": value.manifest_digest,
            "refsDigest": value.refs_digest,
            "defaultCommit": value.default_commit,
            "replaces": value.parent_publication_id,
            "files": value.objects.len(),
            "stored": value.objects.iter().filter(|object| object.verified).count(),
            "pending": pending,
            "placements": placements,
            "canPublish": rules::publication_can_commit(&value),
            "canCancel": rules::publication_can_abort(&value.state),
        })
        .to_string()
        .into()
    }

    /// Uploads one listed file. [`Publication::confirm`] then checks it.
    pub fn upload(
        &self,
        transfer: &Transfer,
        id: f64,
        file: File,
        on_progress: Function,
    ) -> Promise {
        let client = self.client.for_transfer();
        let current = Rc::clone(&self.current);
        let progress = reporter(on_progress);
        transfer.run(client.clone(), async move {
            let id = id as i64;
            let (header, object) = {
                let value = current.borrow();
                let object = value
                    .objects
                    .iter()
                    .find(|object| object.object_id == id)
                    .cloned()
                    .ok_or("The publication doesn't list this file.")?;
                if source::file_size(&file)? != object.byte_size.max(0) as u64 {
                    return Err(format!(
                        "{} changed since it was checked. Choose the folder again.",
                        object.path
                    ));
                }
                (value.clone(), object)
            };
            admission::upload(&client, &header, &object, file, &progress)
                .await
                .map(|()| JsValue::UNDEFINED)
        })
    }

    /// Reads the publication again and checks that the given files are stored.
    pub fn confirm(&self, ids: Vec<f64>) -> Promise {
        let current = Rc::clone(&self.current);
        promise(self.client.for_transfer(), |client| async move {
            let ids: Vec<i64> = ids.into_iter().map(|id| id as i64).collect();
            let before = current.borrow().clone();
            let next = admission::refresh(&client, &before, &ids).await?;
            *current.borrow_mut() = next;
            Ok(JsValue::UNDEFINED)
        })
    }

    /// Makes the publication the registry's current version.
    pub fn publish(&self) -> Promise {
        self.change(
            PUBLISH_SERVICE_COMMIT_REGISTRY_PUBLICATION_PATH,
            CommitRegistryPublicationRequest {
                publication_id: self.current.borrow().publication_id.clone(),
            },
        )
    }

    /// Cancels the publication and marks it failed.
    pub fn cancel(&self) -> Promise {
        self.change(
            PUBLISH_SERVICE_ABORT_REGISTRY_PUBLICATION_PATH,
            AbortRegistryPublicationRequest {
                publication_id: self.current.borrow().publication_id.clone(),
            },
        )
    }

    fn change<R: serde::Serialize + 'static>(&self, path: &'static str, request: R) -> Promise {
        let current = Rc::clone(&self.current);
        promise(self.client.for_transfer(), |client| async move {
            let next: RegistryPublication = client
                .call(path, &request)
                .await
                .map_err(|error| error.to_string())?;
            *current.borrow_mut() = next;
            Ok(JsValue::UNDEFINED)
        })
    }
}
