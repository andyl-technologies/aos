//! Shared Hub + OCI Distribution testbed fixture for container publication CLI tests.

#![allow(dead_code, clippy::expect_used, clippy::unwrap_used)]

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};

use anyhow::{Context as _, Result, bail};
use aos_hub_native::auth::extract::AuthState;
use aos_hub_native::auth::jwt::JwtKeys;
use aos_hub_native::db::{
    Database, EndpointHostInput, EndpointRevisionSpec, NewBindingWriteRevision,
    NewSurfacePlacementSpec, RegistryRecord, RouteSpec, SurfacePlacementRecord, SurfaceTarget,
};
use aos_hub_native::domain::{Permission, Principal, iam};
use aos_hub_native::server::{AppState, router};
use aos_oci_types::{RepositoryName, Sha256Digest, Tag};
use axum::body::Body;
use axum::extract::State;
use axum::http::{Request, StatusCode};
use axum::middleware::Next;
use axum::response::Response;
use serde_json::Value;
use sha2::{Digest as _, Sha256};

use crate::cli_harness::path_str;

const TEST_JWT_SECRET: &[u8] = b"native-container-publication-secret";

/// Recorded Connect call to `ContainerService` alongside the observed `target_tag` digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlObservation {
    pub method: String,
    pub status: StatusCode,
    pub tag_digest: Option<Sha256Digest>,
}

#[derive(Clone)]
struct ObserverState {
    db: Arc<Database>,
    registry_id: i64,
    target_tag: String,
    observations: Arc<Mutex<Vec<ControlObservation>>>,
}

/// Running loopback native Hub configured with primary + replica OCI placements and auth.
pub struct RunningHub {
    pub db: Arc<Database>,
    pub image_snapshots: Arc<aos_hub_native::image_snapshot::ImageSnapshotStore>,
    pub registry: RegistryRecord,
    pub placement_id: i64,
    pub surface: PathBuf,
    pub replica_placement_id: i64,
    pub replica_surface: PathBuf,
    pub authority: String,
    pub origin: String,
    pub bearer: String,
    pub observations: Arc<Mutex<Vec<ControlObservation>>>,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for RunningHub {
    fn drop(&mut self) {
        self.server.abort();
    }
}

/// Spawns an in-memory native Hub with local-fs primary + replica placements and an OCI route.
pub async fn spawn_hub(workspace: &Path, trust_key: &str, target_tag: &str) -> Result<RunningHub> {
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    let address = listener.local_addr()?;
    let authority = address.to_string();
    let origin = format!("http://{authority}/");
    let storage = workspace.join("hub-storage");
    let surface = storage.join("surface");
    let replica_surface = storage.join("replica");
    fs::create_dir_all(&surface)?;
    fs::create_dir_all(&replica_surface)?;

    let db = Arc::new(Database::open_in_memory().await?);
    let org_id = db.create_org("native", "Native publication").await?;
    let registry_id = db
        .create_managed_registry(
            org_id,
            "",
            "containers",
            "private",
            &[trust_key.to_string()],
            true,
        )
        .await?;
    let registry = db
        .registry_by_id(registry_id)
        .await?
        .context("created registry disappeared")?;
    let binding = create_local_binding(
        &db,
        org_id,
        "native-container-publication",
        path_str(&storage)?,
    )
    .await?;
    let placement = create_ready_placement(
        &db,
        SurfaceTarget::Registry(registry.id),
        binding,
        "native-container-publication",
        "surface",
    )
    .await?;
    let replica = create_ready_placement(
        &db,
        SurfaceTarget::Registry(registry.id),
        binding,
        "native-container-publication-replica",
        "replica",
    )
    .await?;
    let write_revision = configure_write_authority(
        &db,
        SurfaceTarget::Registry(registry.id),
        binding,
        &placement,
        "native-container-publication-writer",
    )
    .await?;
    db.bind_surface_placement_write_capability(replica.id, write_revision)
        .await?;
    configure_oci_route(&db, &registry, placement.id, address.port()).await?;

    let user_id = db
        .create_user("publisher@native.example", Some("Native publisher"))
        .await?;
    db.grant_membership("user", user_id, &registry.owner_scope_key, "maintainer")
        .await?;
    let scope = db.registry_authorization_scope(registry.id).await?;
    let (_, provisioning_token) = db
        .create_token(
            Principal::user(user_id),
            &scope,
            &[Permission::Read, Permission::Publish],
            Some("native container publisher"),
            None,
        )
        .await?;
    let token = db
        .validate_token(&provisioning_token)
        .await?
        .context("fixture provisioning token was not accepted")?;
    let keys = JwtKeys::from_secret(TEST_JWT_SECRET);
    let bearer = keys.mint(&token, 900)?;
    let ratelimit = Arc::new(aos_hub_native::ratelimit::RateLimiter::new());
    let auth = Arc::new(AuthState {
        db: Arc::clone(&db),
        jwt_keys: keys,
        access_token_ttl: 900,
        ratelimit: Arc::clone(&ratelimit),
        trusted_proxy: false,
    });
    let snapshots = aos_hub_native::image_snapshot::ImageSnapshotStore::open(workspace)?;
    let state = Arc::new(AppState {
        db: Arc::clone(&db),
        external_url: origin.trim_end_matches('/').to_string(),
        deployment_id: Some("native-container-fixture".into()),
        auth,
        leases: Arc::new(aos_hub_service::lease::InMemoryLease::new()),
        mailer: Arc::new(aos_hub_native::auth::magic::LogMailer),
        dev: false,
        sealer: aos_hub_native::auth::oidc::dev_sealer(),
        secret_versions: aos_hub_model::secret_version::EmptySecretVersionResolver::shared(),
        http: aos_hub_native::fetch::hardened_client().await,
        image_snapshots: Some(Arc::clone(&snapshots)),
        ratelimit,
        trusted_proxy: false,
        delivery_attestation_verifier: None,
        domain_probe_terminator: None,
        identity_domain_verifier: None,
        route_reservation_keyring: None,
        container_rollout: aos_hub_service::container_rollout::ContainerRollout::all_enabled(),
        release_evidence: None,
        maintenance_jobs: None,
        supervisor: None,
    });
    let observations = Arc::new(Mutex::new(Vec::new()));
    let git_surface = surface.clone();
    let git_auth = Arc::clone(&state.auth);
    let git_scope = scope.clone();
    let git_path = format!("/{}/{{*path}}", registry.slug);
    let app = router(state)
        .await
        .route(
            &git_path,
            axum::routing::get(
                move |axum::extract::Path(path): axum::extract::Path<String>,
                      headers: axum::http::HeaderMap| {
                    let surface = git_surface.clone();
                    let auth = Arc::clone(&git_auth);
                    let scope = git_scope.clone();
                    async move {
                        if !fixture_git_read_allowed(&auth, &scope, &headers)
                            .await
                            .unwrap_or(false)
                        {
                            return axum::http::Response::builder()
                                .status(StatusCode::UNAUTHORIZED)
                                .body(Body::empty())
                                .expect("unauthorized response");
                        }
                        if !aos_hub_model::keymap::is_machine_path(&path) {
                            return axum::http::Response::builder()
                                .status(StatusCode::NOT_FOUND)
                                .body(Body::empty())
                                .expect("missing response");
                        }
                        match tokio::fs::read(surface.join(path)).await {
                            Ok(bytes) => axum::http::Response::builder()
                                .header(axum::http::header::CONTENT_LENGTH, bytes.len())
                                .body(Body::from(bytes))
                                .expect("Git object response"),
                            Err(_) => axum::http::Response::builder()
                                .status(StatusCode::NOT_FOUND)
                                .body(Body::empty())
                                .expect("missing response"),
                        }
                    }
                },
            ),
        )
        .layer(axum::middleware::from_fn_with_state(
            ObserverState {
                db: Arc::clone(&db),
                registry_id: registry.id,
                target_tag: target_tag.to_string(),
                observations: Arc::clone(&observations),
            },
            observe_control,
        ));
    let server = tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .expect("native publication Hub server");
    });
    Ok(RunningHub {
        db,
        image_snapshots: snapshots,
        registry,
        placement_id: placement.id,
        surface,
        replica_placement_id: replica.id,
        replica_surface,
        authority,
        origin,
        bearer,
        observations,
        server,
    })
}

/// Verifies that APR Hub staging discovery resolves `upload_url` to `hub`.
pub async fn assert_hub_stage_target(
    hub: &RunningHub,
    upload_url: &str,
    apr_registry: &str,
) -> Result<()> {
    let discovery =
        aos_registry_authoring::registry::staging::hub::target(upload_url, apr_registry).await;
    if let Ok(Some(target)) = &discovery {
        assert_eq!(target.origin, hub.origin.trim_end_matches('/'));
        assert_eq!(target.registry, hub.registry.slug);
        return Ok(());
    }

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(30))
        .build()?;
    let mut response = client
        .get(format!("{}.well-known/aos-deployment", hub.origin))
        .send()
        .await?;
    let status = response.status();
    let deployment_id = response
        .headers()
        .get("x-aos-deployment-id")
        .map(|value| value.to_str().unwrap_or("<invalid header>").to_owned());
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        let remaining = 1_024_usize.saturating_sub(body.len());
        body.extend_from_slice(&chunk[..chunk.len().min(remaining)]);
        if body.len() == 1_024 {
            break;
        }
    }
    bail!(
        "Hub staging target discovery failed: {discovery:?}; deployment response: \
         status={status}, deployment_id={deployment_id:?}, body={:?}",
        String::from_utf8_lossy(&body)
    )
}

/// Publishes a local signed registry working tree to `hub` via `aos hub registry publish upload`.
pub fn publish_signed_registry_surface(
    home: &Path,
    authoring_registry: &Path,
    hub: &RunningHub,
    surface: &Path,
) -> Result<()> {
    let public_head = match fs::read(hub.surface.join("HEAD")) {
        Ok(head) => Some(head),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error).context("reading published registry HEAD"),
    };
    fs::create_dir_all(surface)?;
    for file in aos_registry_authoring::registry::static_upload::collect_static_origin_files(
        authoring_registry,
    )? {
        let destination = surface.join(file.relative_path);
        fs::create_dir_all(destination.parent().context("publication object parent")?)?;
        fs::copy(file.source, destination)?;
    }
    if let Some(head) = public_head {
        fs::write(surface.join("HEAD"), head)?;
    }
    let output = Command::new(env!("CARGO_BIN_EXE_aos"))
        .env("HOME", home)
        .args(["hub", "registry", "publish", "upload", &hub.registry.slug])
        .arg("--root")
        .arg(surface)
        .args(["--hub", &hub.origin, "--token", &hub.bearer])
        .output()
        .context("running typed Hub registry publication")?;
    if !output.status.success() {
        bail!(
            "aos hub registry publish upload failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }
    Ok(())
}

/// Asserts that `ContainerService` observed Begin -> Get -> Commit in order.
pub fn assert_control_sequence(
    hub: &RunningHub,
    before_commit: Option<Sha256Digest>,
    root: Sha256Digest,
) {
    assert_eq!(
        *hub.observations.lock().unwrap(),
        [
            ControlObservation {
                method: "BeginContainerPublication".to_string(),
                status: StatusCode::OK,
                tag_digest: before_commit,
            },
            ControlObservation {
                method: "GetContainerPublication".to_string(),
                status: StatusCode::OK,
                tag_digest: before_commit,
            },
            ControlObservation {
                method: "CommitContainerPublication".to_string(),
                status: StatusCode::OK,
                tag_digest: Some(root),
            },
        ]
    );
}

/// Asserts that `target_tag` in `repository_id` resolves to `expected`.
pub async fn assert_tag(
    db: &Database,
    repository_id: i64,
    target_tag: &str,
    expected: Option<Sha256Digest>,
) -> Result<()> {
    let tags = db.oci_tags(repository_id, 10, None).await?;
    let actual = tags
        .iter()
        .find(|tag| tag.name == Tag::parse(target_tag).expect("fixture tag"))
        .map(|tag| tag.digest);
    assert_eq!(actual, expected);
    Ok(())
}

/// Parameters for executing `aos container publish` against a fixture Hub.
pub struct PublishRunSpec<'a> {
    pub workspace: &'a Path,
    pub layout: &'a Path,
    pub release: &'a Path,
    pub signature_input: &'a Path,
    pub reference: &'a str,
    pub idempotency_key: &'a str,
    pub stage_only: bool,
}

/// Runs `aos container publish` and parses its JSON stdout.
pub fn run_publish(hub: &RunningHub, spec: &PublishRunSpec<'_>) -> Result<Value> {
    let output = publish_output(hub, spec)?;
    if !output.status.success() {
        bail!(
            "aos container publish failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }
    serde_json::from_slice(&output.stdout).context("parsing aos container publish JSON")
}

/// Runs `aos container publish` and returns raw process output.
pub fn publish_output(hub: &RunningHub, spec: &PublishRunSpec<'_>) -> Result<Output> {
    let PublishRunSpec {
        workspace,
        layout,
        release,
        signature_input,
        reference,
        idempotency_key,
        stage_only,
    } = *spec;
    let home = workspace.join("publisher-home");
    fs::create_dir_all(&home)?;
    let mut command = Command::new(env!("CARGO_BIN_EXE_aos"));
    command
        .current_dir(workspace)
        .env("HOME", &home)
        .env("XDG_STATE_HOME", home.join(".local/state"))
        .args(["--json", "--progress", "off", "--color", "never"])
        .args(["container", "publish", "aos", reference])
        .arg("--release")
        .arg(release)
        .arg("--release-layout")
        .arg(layout)
        .arg("--signature-input")
        .arg(signature_input)
        .args(["--registry", &hub.registry.slug])
        .args(["--idempotency-key", idempotency_key])
        .args(["--registry-origin", &hub.origin])
        .args(["--registry-token", &hub.bearer])
        .args(["--hub", &hub.origin])
        .args(["--token", &hub.bearer]);
    if stage_only {
        command
            .arg("--stage-only")
            .arg("--registry-stage")
            .arg(workspace.join("registry-stage.json"));
    }
    command.output().context("running aos container publish")
}

async fn fixture_git_read_allowed(
    auth: &AuthState,
    registry_scope: &str,
    headers: &axum::http::HeaderMap,
) -> Result<bool> {
    let Some(token) = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
    else {
        return Ok(false);
    };
    let Ok(claims) = auth.jwt_keys.verify(token) else {
        return Ok(false);
    };
    let Some((scope, lifecycle)) = auth.db.token_scope_and_lifecycle(&claims.sub).await? else {
        return Ok(false);
    };
    if scope != claims.scope
        || lifecycle != "active"
        || !auth
            .db
            .principal_is_live(&claims.owner_kind, claims.owner_id)
            .await?
    {
        return Ok(false);
    }
    let Some(context) = auth.db.authorization_context(registry_scope).await? else {
        return Ok(false);
    };
    let Some(principal) = iam::claims_principal(&claims) else {
        return Ok(false);
    };
    let grants = auth.db.effective_scopes(principal).await?;
    Ok(iam::token_allows(&claims, Permission::Read, &context)
        && iam::allow(&grants, Permission::Read, &context))
}

async fn create_local_binding(db: &Database, org_id: i64, name: &str, path: &str) -> Result<i64> {
    db.org_by_id(org_id)
        .await?
        .context("binding owner organization disappeared")?;
    db.create_topology_binding(
        None,
        &uuid::Uuid::new_v4().simple().to_string(),
        "instance",
        name,
        "local_fs",
        Some(path),
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
    )
    .await
}

async fn create_ready_placement(
    db: &Database,
    surface: SurfaceTarget,
    binding_id: i64,
    name: &str,
    prefix: &str,
) -> Result<SurfacePlacementRecord> {
    let consumer_scope = match surface {
        SurfaceTarget::Registry(id) => {
            db.registry_by_id(id)
                .await?
                .context("placement registry disappeared")?
                .owner_scope_key
        }
        SurfaceTarget::BinaryCache(id) => {
            db.binary_cache_by_id(id)
                .await?
                .context("placement cache disappeared")?
                .owner_scope_key
        }
    };
    let binding = db
        .binding(binding_id)
        .await?
        .context("placement binding disappeared")?;
    let resource = aos_hub_native::db::GrantResource::Binding {
        id: binding_id,
        stable_id: &binding.stable_id,
    };
    if !db
        .list_consumer_scope_grants(resource)
        .await?
        .iter()
        .any(|grant| grant.consumer_scope_key == consumer_scope && grant.state == "active")
    {
        db.grant_consumer_scope(
            resource,
            &consumer_scope,
            "explicit",
            "test",
            &format!("test-placement-grant-{binding_id}-{name}"),
        )
        .await?;
    }
    let placement = db
        .create_surface_placement(&NewSurfacePlacementSpec {
            surface,
            name: name.to_string(),
            binding_id,
            prefix: prefix.to_string(),
            kind: "complete".to_string(),
            desired_state: "active".to_string(),
            hash_range: None,
            desired_read_enabled: true,
            read_order: 0,
            requires_conditional_writes: false,
        })
        .await?;
    db.observe_surface_placement(placement.id, "ready", "complete", 1)
        .await
}

async fn configure_write_authority(
    db: &Database,
    surface: SurfaceTarget,
    binding_id: i64,
    placement: &SurfacePlacementRecord,
    incarnation_id: &str,
) -> Result<i64> {
    let expected = db
        .current_binding_credential(binding_id, "write")
        .await?
        .map_or(0, |revision| revision.generation);
    let credential = db
        .set_binding_credential_revision(
            binding_id,
            "write",
            "secret://test/write/v1",
            expected,
            &"0".repeat(64),
            "test",
        )
        .await?;
    let credential_generation = db
        .validate_binding_credential_revision(
            binding_id,
            "write",
            credential.generation,
            "valid",
            None,
            credential.head_resource_version,
        )
        .await?
        .generation;
    let revision = db
        .create_binding_write_revision(&NewBindingWriteRevision {
            binding_id,
            write_credential_generation: credential_generation,
            writes_supported: true,
            conditional_writes_supported: true,
            revision_fingerprint: format!("test-write-revision-{binding_id}"),
            capability_fingerprint: "test-writes-and-conditional-writes".to_string(),
        })
        .await?;
    db.observe_binding_write_revision(binding_id, revision.revision, "valid", None, None)
        .await?;
    let state = db
        .binding_write_state(binding_id)
        .await?
        .context("binding write state disappeared")?;
    db.set_current_binding_write_revision(binding_id, revision.revision, state.resource_version)
        .await?;
    db.bind_surface_placement_write_capability(placement.id, revision.revision)
        .await?;
    db.create_surface_write_authority(
        surface,
        incarnation_id,
        placement.id,
        placement.resource_version,
        placement.write_spec_version,
        revision.revision,
    )
    .await?;
    Ok(revision.revision)
}

async fn configure_oci_route(
    db: &Database,
    registry: &RegistryRecord,
    placement_id: i64,
    port: u16,
) -> Result<()> {
    let boundary_id = "boundary:native-container-private";
    let policy = db
        .create_network_policy(
            boundary_id,
            &registry.owner_scope_key,
            registry.org_id,
            "Native container private loopback",
            &aos_hub_native::db::NetworkPolicyIdentitySpec::SourceAllowlist {
                logical_id: "allowlist:native-container-private".to_string(),
            },
            &aos_hub_native::db::NetworkPolicyRevisionSpec {
                protected_transport_required: true,
                trusted_ingress_kind: "none".to_string(),
                trusted_ingress_configuration: "{}".to_string(),
                source_allowlist_cidrs: None,
                probe_location_configuration: "probe-location:local".to_string(),
            },
            "test",
            "request:native-container-boundary",
        )
        .await?;
    let rev = db
        .network_policy_revision(&policy.id, 1)
        .await?
        .context("created network policy revision 1 disappeared")?;
    let verified = db
        .reconcile_network_policy_revision(
            &policy.id,
            rev.revision,
            "verified",
            true,
            "none",
            None,
            rev.resource_version,
        )
        .await?;
    db.activate_network_policy_revision(
        &policy.id,
        rev.revision,
        "overlap",
        None,
        verified.resource_version,
        "system",
        None,
        "request:native-container-boundary-activate",
        None,
        &[],
        &[],
        &[],
    )
    .await?;
    db.create_endpoint(
        "endpoint:native-container",
        &registry.owner_scope_key,
        registry.org_id,
        "http",
        &EndpointHostInput::Ipv4([127, 0, 0, 1]),
        port,
        boundary_id,
        &EndpointRevisionSpec {
            boundary_revision: rev.revision,
            ingress_kind: "hub".to_string(),
            listener_configuration: "listener:native-container".to_string(),
            tls_configuration: "{}".to_string(),
            probe_configuration: "{\"provider\":\"native_file\",\"signerSecretRef\":\"test-probe-key\",\"publicKey\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"}".to_string(),
        },
        Some(1),
        "test",
        "request:native-container-endpoint",
    )
    .await?;
    db.reconcile_endpoint(
        "endpoint:native-container",
        1,
        1,
        "healthy",
        true,
        false,
        None,
        1,
    )
    .await?;

    let access_policy_json = "{}".to_string();
    let access_policy_digest = hex::encode(Sha256::digest(access_policy_json.as_bytes()));
    let canonical_url = format!("http://127.0.0.1:{port}");
    let endpoint = db
        .endpoint("endpoint:native-container")
        .await?
        .context("created endpoint disappeared")?;
    let endpoint_digest = hex::decode(&endpoint.endpoint_identity_digest)?;
    let reservation_digest =
        Database::route_reservation_digest(&[31_u8; 32], &endpoint_digest, "", &canonical_url)?;
    let route = db
        .create_route(
            "route:native-container",
            SurfaceTarget::Registry(registry.id),
            &RouteSpec {
                consumer_scope_key: registry.owner_scope_key.clone(),
                endpoint_id: "endpoint:native-container".to_string(),
                endpoint_generation: 1,
                endpoint_ingress_kind: "hub".to_string(),
                base_path: String::new(),
                mode: "hub_proxy".to_string(),
                access_policy_kind: "hub_auth".to_string(),
                access_policy_json,
                access_policy_digest: access_policy_digest.clone(),
                access_boundary_id: None,
                access_boundary_revision: None,
                external_provider_kind: None,
                external_provider_resource_id: None,
                external_provider_revision: None,
                gateway_id: None,
                gateway_generation: None,
                target_binding_id: None,
                gateway_client_base_path: None,
                target_placement_prefix: None,
                placement_id: Some(placement_id),
                placement_policy_revision_id: None,
                serves_git: false,
                serves_cache: false,
                serves_web: false,
                serves_oci: true,
                enabled: true,
            },
            &canonical_url,
            1,
            &reservation_digest,
            &[(1, reservation_digest.to_vec())],
            None,
            "test",
        )
        .await?;
    db.reconcile_route(
        &route.id,
        route.configuration_generation.context("route generation")?,
        route
            .configuration_digest
            .as_deref()
            .context("route digest")?,
        &access_policy_digest,
        "healthy",
        "verified",
        None,
        None,
        1,
    )
    .await?;
    Ok(())
}

async fn observe_control(
    State(state): State<ObserverState>,
    request: Request<Body>,
    next: Next,
) -> Response {
    let path = request.uri().path().to_string();
    let response = next.run(request).await;
    let Some(method) = path
        .strip_prefix("/aos.hub.v1.ContainerService/")
        .map(ToString::to_string)
    else {
        return response;
    };
    let tag_digest = match state
        .db
        .oci_repository(
            state.registry_id,
            &RepositoryName::parse("aos").expect("fixture repository"),
        )
        .await
        .expect("observer repository lookup")
    {
        Some(repository) => state
            .db
            .oci_tags(repository.id, 10, None)
            .await
            .expect("observer tag lookup")
            .into_iter()
            .find(|tag| tag.name.as_str() == state.target_tag)
            .map(|tag| tag.digest),
        None => None,
    };
    state.observations.lock().unwrap().push(ControlObservation {
        method,
        status: response.status(),
        tag_digest,
    });
    response
}
