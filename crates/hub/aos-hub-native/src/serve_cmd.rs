//! `aos-hub serve` runtime startup, controller wiring, and HTTP/TLS serving loop.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use aos_hub_native::db::Database;
use aos_hub_native::server::AppState;
use aos_hub_service::service::RouteReservationKeyring as _;

use crate::cli_args::ServeArgs;
use crate::{resolve_root, serve_helpers, signing_input};
use aos_hub_model::clock::now_unix_secs as now_secs;

type HybridRuntime = (
    String,
    Arc<aos_hub_db::hybrid_ingress::HybridIngressKey>,
    Arc<aos_hub_native::storage_work::RemoteStorageWorkClient>,
);

type DirectRuntime = Option<Arc<dyn aos_hub_native::direct_upload::DirectUploadTransportFactory>>;

/// Runs the `aos-hub serve` subcommand.
///
/// # Errors
///
/// Returns an error if runtime configuration, database opening, keyring
/// validation, socket binding, TLS setup, or the server loop fails.
#[allow(clippy::too_many_lines)]
pub(crate) async fn run_serve(
    cli_root: Option<PathBuf>,
    cli_database_url: Option<String>,
    args: ServeArgs,
) -> Result<()> {
    let ServeArgs {
        listen,
        dev,
        seed,
        external_url,
        topology,
        hybrid_ingress_key_file,
        hybrid_ingress_previous_key_file,
        hybrid_worker_url,
        hybrid_origin_url,
        hybrid_upload_mode,
        storage_work_key_file,
        storage_work_previous_key_file,
        secret_key_file,
        direct_upload_profile_file,
        direct_upload_acceptance_file,
        direct_upload_review_keys_file,
        direct_upload_guard_key_file,
        tls_certificate_file,
        tls_private_key_file,
        deployment_id,
        release_receipt_key_id,
        release_receipt_key_file,
        channel_receipt_key_id,
        channel_receipt_key_file,
        release_publication_keys_file,
        qualification_keys_file,
        reindex_interval,
        jwt_secret_file,
        jwt_previous_secret_file,
        dns_json_endpoint,
        delivery_attestation_key_file,
        domain_probe_signer_manifest_file,
        route_publication_manifest_file,
        route_publication_public_key,
        route_reservation_keys_file,
        secret_version_manifest_file,
        cloudflare_api_token,
        oci_pull_enabled,
        oci_push_enabled,
        oci_verified_publication_enabled,
        oci_administration_enabled,
        oci_gc_enabled,
        cloudflare_api_token_file,
        trusted_proxy,
        email_relay_url,
        email_api_token,
        email_api_token_file,
        email_from,
    } = args;

    let listen = serve_helpers::resolve_listen_addr(
        listen.as_deref(),
        std::env::var("PORT").ok().as_deref(),
    )?;
    let secret_key_file = secret_key_file.or_else(|| {
        std::env::var_os("HUB_SECRET_KEY_FILE")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    });
    let supervisor = Arc::new(aos_hub_native::supervisor::TaskSupervisor::new());
    let hybrid = topology == "hybrid";
    // Hybrid PostgreSQL mode stores no local state on disk, so avoid creating
    // or chmod'ing HUB_ROOT on read-only container filesystems.
    let root = if hybrid {
        None
    } else {
        Some(resolve_root(cli_root, dev)?)
    };
    let hybrid_origin_host = validate_hybrid_origin_host(
        hybrid,
        hybrid_origin_url.as_deref(),
        external_url.as_deref(),
    )?;
    let mut direct_runtime: Option<
        Arc<dyn aos_hub_native::direct_upload::DirectUploadTransportFactory>,
    > = None;
    anyhow::ensure!(
        hybrid || hybrid_upload_mode.is_none(),
        "HUB_HYBRID_UPLOAD_MODE requires hybrid topology"
    );
    let hybrid_upload_mode = hybrid_upload_mode.unwrap_or_default();
    let hybrid_runtime = if hybrid {
        anyhow::ensure!(
            cli_database_url.as_deref().is_some_and(|url| {
                url.starts_with("postgres://") || url.starts_with("postgresql://")
            }),
            "hybrid serving requires a PostgreSQL HUB_DATABASE_URL"
        );
        anyhow::ensure!(
            external_url
                .as_deref()
                .is_some_and(|url| url.starts_with("https://")),
            "hybrid serving requires an HTTPS external URL"
        );
        anyhow::ensure!(
            !dev && !seed,
            "hybrid serving does not use local demo state"
        );
        anyhow::ensure!(
            jwt_secret_file.is_some(),
            "hybrid serving requires a stable HUB_JWT_SECRET_FILE"
        );
        anyhow::ensure!(
            secret_key_file.is_some(),
            "hybrid serving requires a stable AOS_HUB_SECRET_KEY_FILE"
        );
        let deployment_id = deployment_id
            .as_ref()
            .context("hybrid serving requires HUB_DEPLOYMENT_ID")?
            .clone();
        let ingress_key_file = hybrid_ingress_key_file
            .context("hybrid serving requires HUB_HYBRID_INGRESS_KEY_FILE")?;
        let storage_key_file =
            storage_work_key_file.context("hybrid serving requires HUB_STORAGE_WORK_KEY_FILE")?;
        let worker_url =
            hybrid_worker_url.context("hybrid serving requires HUB_HYBRID_WORKER_URL")?;
        let primary_ingress_raw = aos_hub_native::auth::seal::read_secret_file(&ingress_key_file)?;
        let previous_ingress_raw = hybrid_ingress_previous_key_file
            .as_deref()
            .map(|path| {
                aos_hub_native::auth::seal::read_secret_file(path).with_context(|| {
                    format!("reading previous hybrid ingress key at {}", path.display())
                })
            })
            .transpose()?;
        let ingress_key =
            aos_hub_db::hybrid_ingress::HybridIngressKey::from_primary_and_optional_previous(
                serve_helpers::trim_utf8_secret(&primary_ingress_raw),
                previous_ingress_raw
                    .as_deref()
                    .map(serve_helpers::trim_utf8_secret),
            )?;
        let raw_storage_key = aos_hub_native::auth::seal::read_secret_file(&storage_key_file)?;
        let storage_key = serve_helpers::trim_utf8_secret(&raw_storage_key).to_vec();
        let configured_external_url = external_url
            .as_deref()
            .context("hybrid serving requires an HTTPS external URL")?;
        direct_runtime = build_hybrid_direct_upload_runtime(
            hybrid_upload_mode,
            &worker_url,
            configured_external_url,
            &deployment_id,
            &storage_key,
            direct_upload_profile_file.as_deref(),
            direct_upload_acceptance_file.as_deref(),
            direct_upload_review_keys_file.as_deref(),
            direct_upload_guard_key_file.as_deref(),
        )?;
        let work = aos_hub_native::storage_work::RemoteStorageWorkClient::new(
            &worker_url,
            deployment_id.clone(),
            &storage_key,
        )?;
        let work = if let Some(previous_path) = storage_work_previous_key_file {
            let previous_raw = aos_hub_native::auth::seal::read_secret_file(&previous_path)
                .with_context(|| {
                    format!(
                        "reading previous storage work key at {}",
                        previous_path.display()
                    )
                })?;
            work.with_previous_key(serve_helpers::trim_utf8_secret(&previous_raw))?
        } else {
            work
        };
        let work = Arc::new(work);
        Some((deployment_id, Arc::new(ingress_key), work))
    } else {
        anyhow::ensure!(
            direct_upload_profile_file.is_none()
                && direct_upload_acceptance_file.is_none()
                && direct_upload_review_keys_file.is_none()
                && direct_upload_guard_key_file.is_none(),
            "direct upload profile and guard configuration require hybrid topology"
        );
        None
    };

    let (db, image_snapshots, route_reservation_keyring, seed_reservation_keys) =
        open_database_and_keyring(
            root.as_deref(),
            cli_database_url.as_deref(),
            hybrid,
            dev,
            route_reservation_keys_file,
        )
        .await?;

    // Validate every secret, sealer, keyring, controller, and TLS option before
    // opening the listening TCP socket so load balancers never see an open port
    // on a misconfigured instance.
    let mut jwt_keys = if let Some(path) = jwt_secret_file {
        let raw_secret = aos_hub_native::auth::seal::read_secret_file(&path)
            .with_context(|| format!("reading JWT signing secret at {}", path.display()))?;
        let secret = serve_helpers::trim_utf8_secret(&raw_secret);
        anyhow::ensure!(
            secret.len() >= 32,
            "JWT signing secret must contain at least 32 bytes"
        );
        aos_hub_native::auth::jwt::JwtKeys::from_secret(secret)
    } else if !dev {
        let root_dir = root
            .as_deref()
            .context("--root is required to persist an auto-generated JWT secret")?;
        let secret = aos_hub_native::auth::seal::load_or_create_jwt_secret(root_dir)?;
        tracing::warn!(
            path = %root_dir.join("jwt.key").display(),
            "HUB_JWT_SECRET_FILE / --jwt-secret-file was omitted in non-dev mode; using persisted auto-generated key under hub root (configure --jwt-secret-file explicitly for production)"
        );
        aos_hub_native::auth::jwt::JwtKeys::from_secret(&secret)
    } else {
        aos_hub_native::auth::jwt::JwtKeys::random()
    };
    if let Some(previous_path) = jwt_previous_secret_file {
        let raw_previous = aos_hub_native::auth::seal::read_secret_file(&previous_path)
            .with_context(|| {
                format!(
                    "reading previous JWT signing secret at {}",
                    previous_path.display()
                )
            })?;
        let previous = serve_helpers::trim_utf8_secret(&raw_previous);
        anyhow::ensure!(
            previous.len() >= 32,
            "previous JWT signing secret must contain at least 32 bytes"
        );
        jwt_keys = jwt_keys.with_previous_secret(previous);
    }

    let sealer: Option<Arc<dyn aos_hub_native::auth::oidc::SecretSealer>> = if dev {
        None
    } else if let Some(path) = secret_key_file.as_deref() {
        Some(aos_hub_native::auth::seal::sealer_from_file(path)?.into())
    } else {
        let root_dir = root
            .as_deref()
            .context("AOS_HUB_SECRET_KEY_FILE or --root is required for secret sealing")?;
        Some(aos_hub_native::auth::seal::instance_sealer(root_dir)?.into())
    };

    let release_evidence: Option<
        Arc<dyn aos_hub_service::release_receipt_signer::ReleaseEvidenceAuthority>,
    > = {
        // Decouple HUB_DEPLOYMENT_ID from the 6 release-evidence keys:
        // deployments may advertise a stable deployment identity without
        // enabling release/channel receipt signing unless any of those 6
        // receipt/key inputs are configured.
        let any_release_evidence = release_receipt_key_id.is_some()
            || release_receipt_key_file.is_some()
            || channel_receipt_key_id.is_some()
            || channel_receipt_key_file.is_some()
            || release_publication_keys_file.is_some()
            || qualification_keys_file.is_some();
        if any_release_evidence {
            match (
                deployment_id.clone(),
                release_receipt_key_id,
                release_receipt_key_file,
                channel_receipt_key_id,
                channel_receipt_key_file,
                release_publication_keys_file,
                qualification_keys_file,
            ) {
                (
                    Some(deployment_id),
                    Some(key_id),
                    Some(seed_path),
                    Some(channel_key_id),
                    Some(channel_seed_path),
                    Some(publication_keys_path),
                    Some(qualification_keys_path),
                ) => {
                    let seed =
                        signing_input::read_signing_seed_file(&seed_path).with_context(|| {
                            format!("reading release receipt key at {}", seed_path.display())
                        })?;
                    let channel_seed = signing_input::read_signing_seed_file(&channel_seed_path)
                        .with_context(|| {
                            format!(
                                "reading channel receipt key at {}",
                                channel_seed_path.display()
                            )
                        })?;
                    let publication_keys_source = std::fs::read_to_string(&publication_keys_path)
                        .with_context(|| {
                        format!(
                            "reading publication keys at {}",
                            publication_keys_path.display()
                        )
                    })?;
                    let publication_keys = serde_json::from_str(&publication_keys_source)
                        .context("parsing publication public-key map")?;
                    let qualification_keys_source =
                        std::fs::read_to_string(&qualification_keys_path).with_context(|| {
                            format!(
                                "reading qualification keys at {}",
                                qualification_keys_path.display()
                            )
                        })?;
                    let qualification_keys = serde_json::from_str(&qualification_keys_source)
                        .context("parsing qualification public-key map")?;
                    Some(Arc::new(
                        aos_hub_service::release_receipt_signer::Ed25519ReleaseEvidenceAuthority::from_base64(
                            deployment_id,
                            key_id,
                            seed.trim(),
                            channel_key_id,
                            channel_seed.trim(),
                            publication_keys,
                            qualification_keys,
                        )
                        .context("configuring release evidence authority")?,
                    ))
                }
                _ => anyhow::bail!(
                    "HUB_DEPLOYMENT_ID, HUB_RELEASE_RECEIPT_KEY_ID, HUB_RELEASE_RECEIPT_KEY_FILE, HUB_CHANNEL_RECEIPT_KEY_ID, HUB_CHANNEL_RECEIPT_KEY_FILE, HUB_RELEASE_PUBLICATION_KEYS_FILE, and HUB_QUALIFICATION_KEYS_FILE must be configured together when release evidence is enabled"
                ),
            }
        } else {
            None
        }
    };

    let email_api_token = match (email_api_token, email_api_token_file) {
        (Some(token), None) => Some(token),
        (None, Some(path)) => Some(
            String::from_utf8(
                aos_hub_native::auth::seal::read_secret_file(&path).with_context(|| {
                    format!("reading email relay API token at {}", path.display())
                })?,
            )
            .context("email relay API token is not UTF-8")?
            .trim_end()
            .to_owned(),
        ),
        (None, None) => None,
        (Some(_), Some(_)) => {
            anyhow::bail!("HUB_EMAIL_API_TOKEN and HUB_EMAIL_API_TOKEN_FILE conflict")
        }
    };

    let delivery_attestation_verifier = if let Some(path) = delivery_attestation_key_file {
        let key = aos_hub_native::auth::seal::read_secret_file(&path)
            .with_context(|| format!("reading delivery attestation key at {}", path.display()))?;
        Some(Arc::new(
            aos_hub_service::delivery_attestation::IngressAssertionVerifier::new(&key)
                .context("invalid delivery attestation key")?,
        ))
    } else {
        None
    };

    let secret_versions = if let Some(path) = secret_version_manifest_file {
        Some(aos_hub_native::coreports::load_secret_version_manifest(
            &path,
        )?)
    } else {
        None
    };

    let (dns_endpoint, dev_loopback_dns) = match dns_json_endpoint
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        Some(value) => (value.to_owned(), false),
        None if dev => (
            serve_helpers::spawn_dev_dns_json_stub(supervisor.token()).await?,
            true,
        ),
        None => (serve_helpers::DEFAULT_DNS_JSON_ENDPOINT.to_owned(), false),
    };

    let domain_probe_terminator: Option<
        Arc<dyn aos_hub_service::topology_probe::DomainProbeTerminatorProvider>,
    > = match domain_probe_signer_manifest_file {
        Some(path) => {
            let loader = serve_helpers::make_reloadable_secret_file_loader(path);
            Some(Arc::new(
                aos_hub_service::topology_probe::ManifestDomainProbeTerminatorProvider::from_reloadable_loader(
                    "native_file",
                    loader,
                )
                .context("invalid native domain-probe signer manifest")?,
            ))
        }
        None if dev => {
            let root_dir = root
                .as_deref()
                .context("--root is required to persist dev domain-probe signers")?;
            let path = serve_helpers::ensure_dev_domain_probe_signers(root_dir)?;
            let loader = serve_helpers::make_reloadable_secret_file_loader(path);
            Some(Arc::new(
                aos_hub_service::topology_probe::ManifestDomainProbeTerminatorProvider::from_reloadable_loader(
                    "native_file",
                    loader,
                )
                .context("invalid dev domain-probe signer manifest")?,
            ))
        }
        None => {
            tracing::info!(
                "HUB_DOMAIN_PROBE_SIGNER_MANIFEST_FILE not configured; domain TLS probe signing is disabled"
            );
            None
        }
    };

    let cloudflare_api_token = match (cloudflare_api_token, cloudflare_api_token_file) {
        (Some(token), None) => Some(token),
        (None, Some(path)) => Some(
            String::from_utf8(
                aos_hub_native::auth::seal::read_secret_file(&path).with_context(|| {
                    format!("reading Cloudflare API token at {}", path.display())
                })?,
            )
            .context("Cloudflare API token is not UTF-8")?
            .trim_end()
            .to_owned(),
        ),
        (None, None) => None,
        // clap rejects this combination before dispatch; retain an
        // explicit fail-closed branch for programmatic construction.
        (Some(_), Some(_)) => {
            anyhow::bail!("HUB_CLOUDFLARE_API_TOKEN and HUB_CLOUDFLARE_API_TOKEN_FILE conflict")
        }
    };

    // When external_url is omitted (local/dev serving), bind only now — after
    // all configuration, secrets, DB migration, and manifests validated — so we
    // can derive http://{listen_addr} if an ephemeral port `:0` was requested.
    let (prebound_listener, resolved_external_url) = if let Some(url) = external_url {
        (None, url)
    } else {
        let listener = tokio::net::TcpListener::bind(&listen)
            .await
            .with_context(|| format!("binding {listen}"))?;
        let listen_addr = listener
            .local_addr()
            .context("reading bound listen address")?;
        if seed {
            let root_dir = root.as_deref().context("demo seed requires --root")?;
            maybe_seed_dev(
                &db,
                root_dir,
                image_snapshots.as_ref(),
                listen_addr,
                &format!("http://{listen_addr}"),
                &seed_reservation_keys,
            )
            .await?;
        }
        (Some(listener), format!("http://{listen_addr}"))
    };

    let tls = resolve_tls_config(
        tls_certificate_file,
        tls_private_key_file,
        &resolved_external_url,
        hybrid_origin_host.as_deref(),
    )?;

    let mut app_state = AppState::new(db, resolved_external_url).await;
    app_state.trusted_proxy = trusted_proxy;
    if uses_database_publish_lease(cli_database_url.as_deref()) {
        app_state.leases = Arc::new(aos_hub_service::lease::DatabasePublishLease::new(
            Arc::clone(&app_state.db),
        ));
    }
    validate_publish_lease_admissibility(
        hybrid,
        cli_database_url.as_deref(),
        app_state.leases.as_ref(),
    )?;
    let startup_manifest = build_startup_mechanism_manifest(
        hybrid,
        cli_database_url.as_deref(),
        app_state.leases.as_ref(),
        true,
    );
    validate_startup_mechanism_manifest(
        deployment_topology_mode_from_runtime(hybrid, cli_database_url.as_deref()),
        &startup_manifest,
    )?;
    app_state.container_rollout = aos_hub_service::container_rollout::ContainerRollout {
        pull: oci_pull_enabled,
        push: oci_push_enabled,
        verified_publication: oci_verified_publication_enabled,
        administration: oci_administration_enabled,
        garbage_collection: oci_gc_enabled,
    };
    app_state.deployment_id = deployment_id;
    app_state.release_evidence = release_evidence;
    app_state.auth = Arc::new(aos_hub_native::auth::extract::AuthState {
        db: Arc::clone(&app_state.db),
        jwt_keys,
        access_token_ttl: app_state.auth.access_token_ttl,
        ratelimit: Arc::clone(&app_state.ratelimit),
        trusted_proxy: app_state.trusted_proxy,
    });
    if let Some(relay_url) = email_relay_url {
        app_state.mailer = Arc::new(
            aos_hub_native::coreports::HttpRelayMailer::new(
                app_state.http.clone(),
                relay_url,
                email_api_token,
                email_from,
            )
            .context("configuring HTTP email relay mailer")?,
        );
    }
    app_state.image_snapshots = image_snapshots;
    app_state.route_reservation_keyring = route_reservation_keyring
        .map(|keyring| keyring as Arc<dyn aos_hub_service::service::RouteReservationKeyring>);
    app_state.delivery_attestation_verifier = delivery_attestation_verifier;
    // In dev mode the "check your email" page shows the magic link
    // inline (the default LogMailer logs rather than sends).
    app_state.dev = dev;
    if let Some(sealer) = sealer {
        app_state.sealer = sealer;
    }
    if let Some(secret_versions) = secret_versions {
        app_state.secret_versions = secret_versions;
    }
    app_state.domain_probe_terminator = domain_probe_terminator;

    let route_http: Arc<dyn aos_hub_service::web::console::ports::HttpClient> = Arc::new(
        aos_hub_native::coreports::HubHttpClient::new(app_state.http.clone()),
    );
    app_state.identity_domain_verifier = Some(Arc::new(
        aos_hub_service::topology_probe::DnsJsonIdentityDomainVerifier::new(
            Arc::clone(&route_http),
            dns_endpoint.clone(),
        ),
    ));
    let tls_verifier = aos_hub_service::topology_probe::DomainTlsProbeVerifier::new();
    let mut controller = if dev_loopback_dns {
        aos_hub_service::topology_probe::DomainProbeController::new_dev_loopback(
            Arc::clone(&app_state.db),
            Arc::clone(&route_http),
            tls_verifier,
            dns_endpoint,
            "native-hub",
        )?
    } else {
        aos_hub_service::topology_probe::DomainProbeController::new(
            Arc::clone(&app_state.db),
            Arc::clone(&route_http),
            tls_verifier,
            dns_endpoint,
            "native-hub",
        )?
    };
    let credential_probe: Arc<dyn aos_hub_service::topology_probe::StorageCredentialProbeProvider> =
        if let Some((_, _, work)) = &hybrid_runtime {
            Arc::new(
                aos_hub_native::storage_work::HybridStorageCredentialProbeProvider::new(
                    Arc::clone(work),
                    Arc::clone(&app_state.db),
                ),
            )
        } else {
            Arc::new(
                aos_hub_native::coreports::NativeStorageCredentialProbeProvider::new(
                    app_state.http.clone(),
                    Arc::clone(&app_state.secret_versions),
                ),
            )
        };
    controller = controller.with_storage_credential_probe(credential_probe);
    let mut route_adapters =
        aos_hub_service::topology_probe::ControllerOwnedRouteObservationProvider::new();
    let mut has_route_adapter = false;
    match (
        route_publication_manifest_file,
        route_publication_public_key,
    ) {
        (Some(path), Some(public_key)) => {
            let loader = serve_helpers::make_reloadable_secret_file_loader(path);
            let direct = Arc::new(
                aos_hub_service::topology_probe::SignedManifestRouteObservationProvider::from_reloadable_loader(
                    public_key,
                    Arc::clone(&route_http),
                    loader,
                )
                .context("invalid signed route publication manifest")?,
            );
            route_adapters = route_adapters.with_direct(direct);
            has_route_adapter = true;
        }
        (None, None) => {}
        _ => anyhow::bail!(
            "HUB_ROUTE_PUBLICATION_MANIFEST_FILE and HUB_ROUTE_PUBLICATION_PUBLIC_KEY must be configured together"
        ),
    }
    if let Some(token) = cloudflare_api_token {
        anyhow::ensure!(!token.is_empty(), "Cloudflare API token file is empty");
        let api =
            Arc::new(aos_hub_native::coreports::CloudflareControlPlaneClient::new(token).await?);
        route_adapters = route_adapters.with_external(Arc::new(
            aos_hub_service::topology_probe::CloudflareRouteControlPlane::new(
                api,
                Arc::clone(&route_http),
            ),
        ));
        has_route_adapter = true;
    }
    if has_route_adapter {
        controller = controller.with_route_observer(Arc::new(route_adapters));
    }
    let domain_controller = Arc::new(controller);

    let index_surfaces: Arc<dyn aos_hub_service::fetch::SurfaceProvider> =
        if let Some((_, _, work)) = &hybrid_runtime {
            Arc::new(aos_hub_native::storage_work::HybridSurfaceProvider::new(
                Arc::clone(&app_state.db),
                Arc::clone(work),
            ))
        } else {
            Arc::new(
                aos_hub_native::coreports::HubSurfaceProvider::new(
                    Arc::clone(&app_state.db),
                    app_state.http.clone(),
                    app_state.image_snapshots.clone(),
                )
                .with_credentials(Arc::clone(&app_state.secret_versions))
                .for_image_indexing(),
            )
        };

    let (maintenance_queue, maintenance_rx) =
        aos_hub_native::coreports::NativeMaintenanceQueue::bounded(64);
    app_state.maintenance_jobs = Some(Arc::new(maintenance_queue));
    app_state.supervisor = Some(Arc::clone(&supervisor));
    // The console footer label is single-sourced in core; set it to this
    // binary's name + version so the footer reflects the serving hub.
    aos_hub_service::web::console_render::set_app_version(concat!(
        "aos-hub ",
        env!("CARGO_PKG_VERSION")
    ));
    let state = Arc::new(app_state);

    // Build and validate the router BEFORE binding the listening port so any
    // invalid deployment_id, verify concurrency, or direct-upload config fails
    // fast without accepting TCP connections.
    let app = build_router(
        Arc::clone(&state),
        tls.as_ref().map(|(_, _, server_name)| server_name.clone()),
        hybrid_runtime.clone(),
        direct_runtime,
        hybrid_upload_mode,
    )
    .await?;

    let listener = match prebound_listener {
        Some(listener) => listener,
        None => {
            let listener = tokio::net::TcpListener::bind(&listen)
                .await
                .with_context(|| format!("binding {listen}"))?;
            if seed {
                let listen_addr = listener
                    .local_addr()
                    .context("reading bound listen address")?;
                let root_dir = root.as_deref().context("demo seed requires --root")?;
                maybe_seed_dev(
                    &state.db,
                    root_dir,
                    state.image_snapshots.as_ref(),
                    listen_addr,
                    &state.external_url,
                    &seed_reservation_keys,
                )
                .await?;
            }
            listener
        }
    };

    // Start background tasks only after configuration, DB, router, and socket
    // binding succeed.
    if let Some((_, _, work)) = &hybrid_runtime {
        serve_helpers::spawn_hybrid_capabilities_sync(&supervisor, Arc::clone(work));
    }
    if let Some(snapshots) = state.image_snapshots.clone() {
        let snapshot_db = Arc::clone(&state.db);
        supervisor.spawn_periodic(
            "image-snapshot-gc",
            std::time::Duration::from_secs(60),
            true,
            move || {
                let snapshots = Arc::clone(&snapshots);
                let snapshot_db = Arc::clone(&snapshot_db);
                async move {
                    if let Err(error) = snapshots.collect(&snapshot_db, 100).await {
                        tracing::warn!(
                            error = %format!("{error:#}"),
                            "image snapshot collection failed"
                        );
                    }
                }
            },
        );
    }

    // Run initial indexing in the background so startup never blocks socket
    // serving on upstream network fetches.
    if reindex_interval > 0 {
        let db = Arc::clone(&state.db);
        let index_surfaces_loop = Arc::clone(&index_surfaces);
        supervisor.spawn_periodic(
            "periodic-reindex",
            std::time::Duration::from_secs(reindex_interval),
            true,
            move || {
                let db = Arc::clone(&db);
                let index_surfaces = Arc::clone(&index_surfaces_loop);
                async move {
                    index_all(&db, index_surfaces.as_ref()).await;
                }
            },
        );
    } else {
        let db = Arc::clone(&state.db);
        let index_surfaces_once = Arc::clone(&index_surfaces);
        let token = supervisor.token();
        tokio::spawn(async move {
            tokio::select! {
                () = token.cancelled() => {}
                () = index_all(&db, index_surfaces_once.as_ref()) => {}
            }
        });
    }
    {
        let db = Arc::clone(&state.db);
        let mirror_work = hybrid_runtime.as_ref().map(|(_, _, work)| Arc::clone(work));
        supervisor.spawn_periodic(
            "periodic-housekeeping",
            std::time::Duration::from_secs(60),
            true,
            move || {
                let db = Arc::clone(&db);
                let mirror_work = mirror_work.clone();
                async move {
                    aos_hub_native::mirror::scheduler::sync_due_mirrors(
                        &db,
                        mirror_work.as_ref(),
                        now_secs(),
                    )
                    .await;
                    prune_expired_invitation_secrets(&db).await;
                    prune_expired_oidc_flows(&db).await;
                    prune_expired_egress_nonces(&db).await;
                    match aos_hub_native::export::purge_expired_orgs(&db, now_secs()).await {
                        Ok(purged) => {
                            for slug in &purged {
                                tracing::info!(org = %slug, "purged expired org");
                            }
                        }
                        Err(err) => {
                            tracing::warn!(
                                error = %format!("{err:#}"),
                                "org purge failed"
                            );
                        }
                    }
                }
            },
        );
    }

    let inventory_db = Arc::clone(&state.db);
    let (inventory_surfaces, inventory_writers): (
        Arc<dyn aos_hub_service::fetch::SurfaceProvider>,
        Arc<dyn aos_hub_service::surface_write::SurfaceWriteProvider>,
    ) = if let Some((_, _, work)) = &hybrid_runtime {
        (
            Arc::new(aos_hub_native::storage_work::HybridSurfaceProvider::new(
                Arc::clone(&inventory_db),
                Arc::clone(work),
            )),
            Arc::new(aos_hub_native::storage_work::HybridSurfaceWrites::new(
                Arc::clone(&inventory_db),
                Arc::clone(work),
            )),
        )
    } else {
        (
            Arc::new(
                aos_hub_native::coreports::HubSurfaceProvider::new(
                    Arc::clone(&inventory_db),
                    state.http.clone(),
                    state.image_snapshots.clone(),
                )
                .with_credentials(Arc::clone(&state.secret_versions)),
            ),
            Arc::new(
                aos_hub_native::coreports::HubSurfaceWriteProvider::new(
                    Arc::clone(&inventory_db),
                    state.http.clone(),
                )
                .with_credentials(Arc::clone(&state.secret_versions)),
            ),
        )
    };

    supervisor.spawn_schema_drift_check(
        Arc::clone(&inventory_db),
        std::time::Duration::from_secs(30),
    );

    let placement_scans = Arc::new(
        aos_hub_service::placement_scan::PlacementScanController::new(
            Arc::clone(&inventory_db),
            Arc::clone(&inventory_surfaces),
        )
        .with_writes(Arc::clone(&inventory_writers)),
    );
    let placement_drains = Arc::new(
        aos_hub_service::placement_scan::PlacementDrainController::new(
            Arc::clone(&inventory_db),
            Arc::clone(&inventory_surfaces),
        )
        .with_writes(Arc::clone(&inventory_writers)),
    );
    let registry_deletions = Arc::new(
        aos_hub_service::registry_delete_controller::RegistryDeletionController::new(
            Arc::clone(&inventory_db),
            Arc::clone(&inventory_surfaces),
            if hybrid {
                "hybrid-registry-delete"
            } else {
                "native-registry-delete"
            },
            aos_hub_service::oci_inventory_controller::NATIVE_OCI_INVENTORY_DISPATCH_BUDGET,
        ),
    );
    {
        let registry_deletions = Arc::clone(&registry_deletions);
        let placement_scans = Arc::clone(&placement_scans);
        let placement_drains = Arc::clone(&placement_drains);
        supervisor.spawn_periodic(
            "registry-delete-and-placement-scan",
            std::time::Duration::from_secs(2),
            true,
            move || {
                let registry_deletions = Arc::clone(&registry_deletions);
                let placement_scans = Arc::clone(&placement_scans);
                let placement_drains = Arc::clone(&placement_drains);
                async move {
                    if let Err(error) = registry_deletions.run_due(5).await {
                        tracing::warn!(
                            error = %format!("{error:#}"),
                            "registry deletion controller pass failed"
                        );
                    }
                    if let Err(error) = placement_scans.run_due(5).await {
                        tracing::warn!(
                            error = %format!("{error:#}"),
                            "placement scan controller pass failed"
                        );
                    }
                    match placement_drains.run_due(5).await {
                        Ok(report) if report.objects_replicated > 0 || report.drain_ready > 0 => {
                            tracing::info!(
                                draining_scanned = report.draining_scanned,
                                objects_replicated = report.objects_replicated,
                                drain_ready = report.drain_ready,
                                blocked_no_sibling = report.blocked_no_sibling,
                                "placement drain controller pass completed"
                            );
                        }
                        Ok(_) => {}
                        Err(error) => {
                            tracing::warn!(
                                error = %format!("{error:#}"),
                                "placement drain controller pass failed"
                            );
                        }
                    }
                }
            },
        );
    }

    let cache_gc = Arc::new(
        aos_hub_service::gc_controller::CacheGcDeletionController::new(
            Arc::clone(&inventory_db),
            Arc::clone(&inventory_writers),
        ),
    );
    {
        let cache_gc = Arc::clone(&cache_gc);
        supervisor.spawn_periodic(
            "cache-gc-deletion",
            std::time::Duration::from_secs(5),
            true,
            move || {
                let cache_gc = Arc::clone(&cache_gc);
                async move {
                    if let Err(error) = cache_gc.run_due(now_secs(), 100).await {
                        tracing::warn!(
                            error = %format!("{error:#}"),
                            "physical cache deletion controller pass failed"
                        );
                    }
                }
            },
        );
    }

    let conditional_delete_probes = Arc::new(
        aos_hub_service::conditional_delete_probe::ConditionalDeleteProbeController::new(
            Arc::clone(&inventory_db),
            Arc::clone(&inventory_surfaces),
            Arc::clone(&inventory_writers),
        ),
    );
    let oci_gc_controller = Arc::new(
        aos_hub_service::oci_gc_controller::OciGcDeletionController::new(
            Arc::clone(&inventory_db),
            Arc::clone(&inventory_surfaces),
            Arc::clone(&inventory_writers),
        ),
    );
    let oci_untracked_repair_controller = Arc::new(
        aos_hub_service::oci_gc_controller::OciUntrackedRepairController::new(
            Arc::clone(&inventory_db),
            Arc::clone(&inventory_writers),
        ),
    );
    let oci_inventory_controller = Arc::new(
        aos_hub_service::oci_inventory_controller::OciProviderInventoryController::new(
            Arc::clone(&inventory_db),
            Arc::clone(&inventory_surfaces),
        ),
    );
    if oci_gc_enabled {
        let (collector_id, idempotency_prefix) = inventory_collector_identities(hybrid);
        spawn_oci_provider_inventory(
            &supervisor,
            Arc::clone(&oci_inventory_controller),
            collector_id,
            idempotency_prefix,
        );
    }
    {
        let inventory_db = Arc::clone(&inventory_db);
        let mut direct_upload_reap_hook =
            aos_hub_native::direct_upload::reap_hook::NativeDirectUploadReapHook::new(
                Arc::clone(&inventory_db),
                Arc::clone(&state.secret_versions),
                state.http.clone(),
            )
            .with_surface_writers(Arc::clone(&inventory_writers));
        if let Some((_, _, work)) = &hybrid_runtime {
            direct_upload_reap_hook = direct_upload_reap_hook.with_storage_work(Arc::clone(work));
        }
        let direct_upload_reap_hook = Arc::new(direct_upload_reap_hook);
        let direct_upload_reaper = Arc::new(
            aos_hub_service::direct_upload_reaper::DirectUploadReaper::new(Arc::clone(
                &inventory_db,
            ))
            .with_hook(direct_upload_reap_hook),
        );
        let inventory_surfaces = Arc::clone(&inventory_surfaces);
        let inventory_writers = Arc::clone(&inventory_writers);
        let oci_gc_controller = Arc::clone(&oci_gc_controller);
        let oci_untracked_repair_controller = Arc::clone(&oci_untracked_repair_controller);
        let conditional_delete_probes = Arc::clone(&conditional_delete_probes);
        let gc_actor = if hybrid {
            "hybrid-oci-gc"
        } else {
            "native-oci-gc"
        };
        let repair_actor = if hybrid {
            "hybrid-oci-untracked-repair"
        } else {
            "native-oci-untracked-repair"
        };
        supervisor.spawn_periodic(
            "storage-recovery-and-gc",
            std::time::Duration::from_secs(60),
            true,
            move || {
                let inventory_db = Arc::clone(&inventory_db);
                let direct_upload_reaper = Arc::clone(&direct_upload_reaper);
                let inventory_surfaces = Arc::clone(&inventory_surfaces);
                let inventory_writers = Arc::clone(&inventory_writers);
                let oci_gc_controller = Arc::clone(&oci_gc_controller);
                let oci_untracked_repair_controller = Arc::clone(&oci_untracked_repair_controller);
                let conditional_delete_probes = Arc::clone(&conditional_delete_probes);
                async move {
                    if let Err(error) = direct_upload_reaper.reap(now_secs()).await {
                        tracing::warn!(
                            error = %format!("{error:#}"),
                            "expired direct upload reaper pass failed"
                        );
                    }
                    if let Err(error) =
                        aos_hub_service::retention_prune::RetentionPruneController::new(Arc::clone(
                            &inventory_db,
                        ))
                        .run_bounded(now_secs(), 4)
                        .await
                    {
                        tracing::warn!(
                            error = %format!("{error:#}"),
                            "database retention prune pass failed"
                        );
                    }
                    if let Err(error) = aos_hub_service::oci::recover_expired_oci_work(
                        &inventory_db,
                        inventory_writers.as_ref(),
                        now_secs(),
                        100,
                    )
                    .await
                    {
                        tracing::warn!(
                            error = %format!("{error:#}"),
                            "expired OCI work recovery failed"
                        );
                    }
                    if let Err(error) = aos_hub_service::cache_scan::reap_due_cache_tombstones(
                        &inventory_db,
                        now_secs(),
                    )
                    .await
                    {
                        tracing::warn!(
                            error = %format!("{error:#}"),
                            "cache tombstone reap failed"
                        );
                    }
                    if let Err(error) = aos_hub_service::cache_scan::recover_expired_cache_writes(
                        &inventory_db,
                        inventory_surfaces.as_ref(),
                        inventory_writers.as_ref(),
                        now_secs(),
                        aos_hub_service::cache_scan::MAX_CLEANUP_ITEMS_PER_PASS,
                    )
                    .await
                    {
                        tracing::warn!(
                            error = %format!("{error:#}"),
                            "expired cache write recovery failed"
                        );
                    }
                    if oci_gc_enabled {
                        if let Err(error) =
                            oci_gc_controller.run_due(gc_actor, now_secs(), 100).await
                        {
                            tracing::warn!(
                                error = %format!("{error:#}"),
                                "OCI GC deletion controller pass failed"
                            );
                        }
                        if let Err(error) = oci_untracked_repair_controller
                            .run_due(repair_actor, now_secs(), 100)
                            .await
                        {
                            tracing::warn!(
                                error = %format!("{error:#}"),
                                "OCI untracked repair controller pass failed"
                            );
                        }
                        if let Err(error) = conditional_delete_probes.run_due(now_secs(), 10).await
                        {
                            tracing::warn!(
                                error = %format!("{error:#}"),
                                "conditional-delete capability probe failed"
                            );
                        }
                    }
                    let caches = match inventory_db.list_binary_caches().await {
                        Ok(caches) => caches,
                        Err(error) => {
                            tracing::warn!(
                                error = %format!("{error:#}"),
                                "listing cache inventories failed"
                            );
                            return;
                        }
                    };
                    for cache in caches
                        .into_iter()
                        .filter(|cache| cache.deleted_at.is_none())
                    {
                        if let Err(error) = aos_hub_service::cache_scan::rescan_cache(
                            &inventory_db,
                            inventory_surfaces.as_ref(),
                            &cache,
                        )
                        .await
                        {
                            tracing::warn!(
                                cache = %cache.slug,
                                error = %format!("{error:#}"),
                                "cache inventory pass failed"
                            );
                        }
                    }
                }
            },
        );
    }
    {
        let domain_controller = Arc::clone(&domain_controller);
        supervisor.spawn_periodic(
            "domain-probe-controller",
            std::time::Duration::from_secs(2),
            true,
            move || {
                let domain_controller = Arc::clone(&domain_controller);
                async move {
                    if let Err(error) = domain_controller.run_due(25).await {
                        tracing::warn!(
                            error = %format!("{error:#}"),
                            "domain probe controller pass failed"
                        );
                    }
                }
            },
        );
    }
    let maintenance_ctx = serve_helpers::MaintenanceContext {
        db: Arc::clone(&state.db),
        index_surfaces: Arc::clone(&index_surfaces),
        surfaces: Arc::clone(&inventory_surfaces),
        writers: Arc::clone(&inventory_writers),
        domain_controller,
        cache_gc,
        oci_gc: oci_gc_controller,
        oci_untracked_repair: oci_untracked_repair_controller,
        oci_inventory: oci_inventory_controller,
        conditional_delete_probes,
        hybrid,
        oci_gc_enabled,
    };
    let maintenance_rx = Arc::new(tokio::sync::Mutex::new(maintenance_rx));
    supervisor.spawn_supervised("on-demand-maintenance", 60, move |ctx| {
        let maintenance_ctx = maintenance_ctx.clone();
        let maintenance_rx = Arc::clone(&maintenance_rx);
        async move {
            let mut rx = maintenance_rx.lock().await;
            let mut heartbeat_tick = tokio::time::interval(std::time::Duration::from_secs(30));
            heartbeat_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    () = ctx.token().cancelled() => break,
                    _ = heartbeat_tick.tick() => {
                        ctx.heartbeat();
                    }
                    maybe_job = rx.recv() => {
                        let Some(job) = maybe_job else {
                            break;
                        };
                        ctx.heartbeat();
                        serve_helpers::execute_maintenance_job(
                            &maintenance_ctx,
                            job,
                            now_secs(),
                        )
                        .await;
                        ctx.heartbeat();
                    }
                }
            }
        }
    });
    // Resolve webhook signing material only inside the delivery worker;
    // control-plane rows and replay records carry immutable references.
    {
        let db = Arc::clone(&state.db);
        let http = state.http.clone();
        let secrets = Arc::clone(&state.secret_versions);
        supervisor.spawn_periodic(
            "webhook-delivery",
            std::time::Duration::from_secs(5),
            true,
            move || {
                let db = Arc::clone(&db);
                let http = http.clone();
                let secrets = Arc::clone(&secrets);
                async move {
                    aos_hub_native::webhook::deliver_due_pass(&db, &http, secrets.as_ref()).await;
                }
            },
        );
    }
    let root_label = root
        .as_deref()
        .map(|path| path.display().to_string())
        .unwrap_or_else(|| "<none>".to_owned());
    tracing::info!(%listen, root = %root_label, "aos-hub serving");
    let serve_result = serve_listener(listener, tls, app).await;
    supervisor
        .shutdown(std::time::Duration::from_secs(10))
        .await;
    serve_result?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_hybrid_direct_upload_runtime(
    hybrid_upload_mode: aos_hub_db::hybrid_upload::HybridUploadMode,
    worker_url: &str,
    external_url: &str,
    deployment_id: &str,
    storage_key: &[u8],
    profile_file: Option<&Path>,
    acceptance_file: Option<&Path>,
    review_keys_file: Option<&Path>,
    guard_key_file: Option<&Path>,
) -> Result<DirectRuntime> {
    if profile_file.is_some() && (acceptance_file.is_some() || review_keys_file.is_some()) {
        anyhow::bail!(
            "configure either HUB_DIRECT_UPLOAD_PROFILE_FILE or HUB_DIRECT_UPLOAD_ACCEPTANCE_FILE with HUB_DIRECT_UPLOAD_REVIEW_KEYS_FILE, not both"
        );
    }

    match (
        profile_file,
        acceptance_file,
        review_keys_file,
        guard_key_file,
    ) {
        (Some(profile_file), None, None, Some(guard_key_file)) => {
            let profile =
                aos_hub_native::cloudflare::HybridDirectUploadDeployConfig::from_file(profile_file)?;
            let raw_guard_key = aos_hub_native::auth::seal::read_secret_file(guard_key_file)
                .with_context(|| {
                    format!(
                        "reading direct upload guard key at {}",
                        guard_key_file.display()
                    )
                })?;
            let guard_key = serve_helpers::trim_utf8_secret(&raw_guard_key);
            Ok(Some(Arc::new(
                aos_hub_native::direct_upload::authority::NativeDirectUploadRuntime::from_managed_profile(
                    worker_url,
                    external_url,
                    deployment_id,
                    storage_key,
                    guard_key,
                    profile,
                )?,
            )))
        }
        (None, Some(acceptance_file), Some(review_keys_file), Some(guard_key_file)) => {
            let acceptances =
                aos_hub_native::direct_upload::authority::NativeDirectUploadAcceptances::from_files_for_positive_recovery(
                    acceptance_file,
                    review_keys_file,
                )?;
            let raw_guard_key = aos_hub_native::auth::seal::read_secret_file(guard_key_file)
                .with_context(|| {
                    format!(
                        "reading direct upload guard key at {}",
                        guard_key_file.display()
                    )
                })?;
            let guard_key = serve_helpers::trim_utf8_secret(&raw_guard_key);
            Ok(Some(Arc::new(
                aos_hub_native::direct_upload::authority::NativeDirectUploadRuntime::new_for_positive_recovery(
                    worker_url,
                    deployment_id,
                    storage_key,
                    guard_key,
                    acceptances,
                )?,
            )))
        }
        (None, None, None, None) => {
            anyhow::ensure!(
                hybrid_upload_mode != aos_hub_db::hybrid_upload::HybridUploadMode::Direct,
                "hybrid direct upload mode (HUB_HYBRID_UPLOAD_MODE=direct) requires \
                 HUB_DIRECT_UPLOAD_PROFILE_FILE and HUB_DIRECT_UPLOAD_GUARD_KEY_FILE \
                 (or HUB_DIRECT_UPLOAD_ACCEPTANCE_FILE, HUB_DIRECT_UPLOAD_REVIEW_KEYS_FILE, \
                 and HUB_DIRECT_UPLOAD_GUARD_KEY_FILE); set HUB_HYBRID_UPLOAD_MODE=worker_proxy \
                 to use Worker proxy uploads instead"
            );
            Ok(None)
        }
        (Some(_), None, None, None) => anyhow::bail!(
            "HUB_DIRECT_UPLOAD_PROFILE_FILE and HUB_DIRECT_UPLOAD_GUARD_KEY_FILE must be configured together"
        ),
        _ => anyhow::bail!(
            "direct upload requires either HUB_DIRECT_UPLOAD_PROFILE_FILE and \
             HUB_DIRECT_UPLOAD_GUARD_KEY_FILE, or HUB_DIRECT_UPLOAD_ACCEPTANCE_FILE, \
             HUB_DIRECT_UPLOAD_REVIEW_KEYS_FILE, and HUB_DIRECT_UPLOAD_GUARD_KEY_FILE together"
        ),
    }
}

fn validate_hybrid_origin_host(
    hybrid: bool,
    hybrid_origin_url: Option<&str>,
    external_url: Option<&str>,
) -> Result<Option<String>> {
    if !hybrid {
        return Ok(None);
    }
    let origin_url = hybrid_origin_url.context("hybrid serving requires HUB_HYBRID_ORIGIN_URL")?;
    let origin = url::Url::parse(origin_url).context("parsing the hybrid Native origin URL")?;
    anyhow::ensure!(
        origin.scheme() == "https"
            && origin.path() == "/"
            && origin.query().is_none()
            && origin.fragment().is_none()
            && origin.username().is_empty()
            && origin.password().is_none(),
        "hybrid Native origin URL must be an HTTPS origin"
    );
    let configured_external =
        external_url.context("hybrid serving requires an HTTPS external URL")?;
    let public = url::Url::parse(configured_external).context("parsing the hybrid public URL")?;
    anyhow::ensure!(
        origin.origin() != public.origin(),
        "hybrid Native origin must differ from the public Worker origin"
    );
    let host = origin
        .host_str()
        .context("hybrid Native origin URL has no hostname")?;
    anyhow::ensure!(
        host.parse::<std::net::IpAddr>().is_err(),
        "hybrid Native origin must use a DNS hostname for SNI"
    );
    Ok(Some(host.to_owned()))
}

async fn open_database_and_keyring(
    root: Option<&Path>,
    database_url: Option<&str>,
    hybrid: bool,
    dev: bool,
    route_reservation_keys_file: Option<PathBuf>,
) -> Result<(
    Arc<Database>,
    Option<Arc<aos_hub_native::image_snapshot::ImageSnapshotStore>>,
    Option<Arc<aos_hub_service::service::ConfiguredRouteReservationKeyring>>,
    Vec<aos_hub_service::service::RouteReservationKey>,
)> {
    let db = Arc::new(match database_url {
        Some(database_url) => Database::connect(database_url).await?,
        None => {
            let root = root.context("--root is required when HUB_DATABASE_URL is not set")?;
            Database::open(&root.join("hub.db")).await?
        }
    });
    if hybrid {
        db.ensure_instance_default_binding(
            "deployment_r2",
            None,
            Some(aos_hub_model::binding::DEPLOYMENT_R2_ATTACHMENT),
        )
        .await
        .context("provisioning hybrid Hub instance-default binding")?;
    } else {
        let root = root.context("--root is required for native serving")?;
        let storage_root = root.join("storage");
        std::fs::create_dir_all(&storage_root).with_context(|| {
            format!(
                "creating native Hub storage root {}",
                storage_root.display()
            )
        })?;
        let storage_root_text = storage_root
            .to_str()
            .context("native Hub storage root is not valid UTF-8")?;
        if !database_url.is_some_and(|database_url| {
            database_url.starts_with("postgres://")
                || database_url.starts_with("postgresql://")
                || database_url.starts_with("mysql://")
        }) {
            db.ensure_instance_default_binding("local_fs", Some(storage_root_text), None)
                .await
                .context("provisioning native Hub instance-default binding")?;
        }
    }
    let image_snapshots = if hybrid {
        None
    } else {
        let root = root.context("--root is required for native image snapshots")?;
        let snapshots = aos_hub_native::image_snapshot::ImageSnapshotStore::open(root)?;
        snapshots.load_tracked(&db).await?;
        Some(snapshots)
    };
    let route_reservation_keys_path = match route_reservation_keys_file {
        Some(path) => Some(path),
        None if dev => {
            let root = root.context("--root is required for dev route reservation keys")?;
            Some(serve_helpers::ensure_dev_route_reservation_keys(root)?)
        }
        None => {
            tracing::info!(
                "HUB_ROUTE_RESERVATION_KEYS_FILE not configured; route URL reservations are disabled"
            );
            None
        }
    };
    let (route_reservation_keyring, seed_reservation_keys) =
        if let Some(path) = route_reservation_keys_path {
            let route_reservation_keys = String::from_utf8(
                aos_hub_native::auth::seal::read_secret_file(&path).with_context(|| {
                    format!("reading route reservation keyring at {}", path.display())
                })?,
            )
            .context("route reservation keyring is not UTF-8")?;
            let keyring = Arc::new(
                aos_hub_service::service::ConfiguredRouteReservationKeyring::from_json(
                    &route_reservation_keys,
                )
                .context("invalid native route reservation keyring")?,
            );
            keyring
                .validate_referenced_versions(&db)
                .await
                .context("route reservation keyring cannot open this database")?;
            let seed_keys = keyring.snapshot()?;
            (Some(keyring), seed_keys)
        } else {
            (None, Vec::new())
        };
    Ok((
        db,
        image_snapshots,
        route_reservation_keyring,
        seed_reservation_keys,
    ))
}

fn resolve_tls_config(
    tls_certificate_file: Option<PathBuf>,
    tls_private_key_file: Option<PathBuf>,
    external_url: &str,
    hybrid_origin_host: Option<&str>,
) -> Result<Option<(PathBuf, PathBuf, String)>> {
    match (tls_certificate_file, tls_private_key_file) {
        (Some(certificate), Some(private_key)) => {
            let public_url =
                url::Url::parse(external_url).context("parsing the native TLS external URL")?;
            anyhow::ensure!(
                public_url.scheme() == "https",
                "native TLS requires an https external URL"
            );
            let server_name = match hybrid_origin_host {
                Some(host) => host,
                None => public_url
                    .host_str()
                    .context("native TLS external URL has no hostname")?,
            };
            anyhow::ensure!(
                server_name.parse::<std::net::IpAddr>().is_err(),
                "native TLS external URL must use a DNS hostname for SNI"
            );
            aos_hub_native::native_tls::NativeTlsListener::validate_files(
                &certificate,
                &private_key,
            )?;
            Ok(Some((certificate, private_key, server_name.to_owned())))
        }
        (None, None) => Ok(None),
        _ => anyhow::bail!(
            "HUB_TLS_CERTIFICATE_FILE and HUB_TLS_PRIVATE_KEY_FILE must be configured together"
        ),
    }
}

async fn maybe_seed_dev(
    db: &Database,
    root: &Path,
    image_snapshots: Option<&Arc<aos_hub_native::image_snapshot::ImageSnapshotStore>>,
    listen_addr: SocketAddr,
    external_url: &str,
    seed_reservation_keys: &[aos_hub_service::service::RouteReservationKey],
) -> Result<()> {
    match aos_hub_native::seed::seed_dev_with_snapshots(
        db,
        root,
        Arc::clone(image_snapshots.context("demo seed requires image snapshots")?),
        &aos_hub_native::seed::SeedRouteConfig {
            listen_addr,
            external_url,
            reservation_keys: seed_reservation_keys,
        },
    )
    .await
    {
        Ok(aos_hub_native::seed::SeedOutcome::Seeded(report)) => {
            use aos_hub_native::seed::showcase;
            if showcase::is_private_to_this_machine(listen_addr, external_url) {
                showcase::furnish(db).await?;
            }
            report.print();
        }
        Ok(aos_hub_native::seed::SeedOutcome::AlreadySeeded) => {
            tracing::info!("seed skipped: demo data already present");
        }
        Err(err) => {
            tracing::warn!(error = %format!("{err:#}"), "dev seed failed");
        }
    }
    Ok(())
}

async fn build_router(
    state: Arc<AppState>,
    tls_server_name: Option<String>,
    hybrid_runtime: Option<HybridRuntime>,
    direct_runtime: DirectRuntime,
    hybrid_upload_mode: aos_hub_db::hybrid_upload::HybridUploadMode,
) -> Result<axum::Router> {
    match hybrid_runtime {
        Some((deployment_id, key, work)) => {
            aos_hub_native::server::try_router_with_hybrid_upload_mode(
                state,
                key,
                deployment_id,
                work,
                direct_runtime,
                hybrid_upload_mode,
            )
            .await
        }
        None => {
            let transport =
                tls_server_name.map(|server_name| aos_hub_service::connect::VerifiedTransport {
                    scheme: "https".to_owned(),
                    ingress_kind: "hub".to_owned(),
                    tls_identity: Some(aos_hub_db::db::InboundEndpointHost::Domain(server_name)),
                });
            aos_hub_native::server::try_router_with_transport(state, transport).await
        }
    }
}

async fn serve_listener(
    listener: tokio::net::TcpListener,
    tls: Option<(PathBuf, PathBuf, String)>,
    app: axum::Router,
) -> Result<()> {
    // `into_make_service_with_connect_info` injects the TCP peer
    // address as `ConnectInfo<SocketAddr>` so the rate limiter keys on
    // the real client when no trusted proxy fronts the hub.
    if let Some((certificate, private_key, server_name)) = tls {
        let tls_listener = aos_hub_native::native_tls::NativeTlsListener::new(
            listener,
            &certificate,
            &private_key,
            server_name,
        )?;
        axum::serve(
            tls_listener,
            app.into_make_service_with_connect_info::<aos_hub_native::native_tls::NativeTlsPeer>(),
        )
        .with_graceful_shutdown(aos_hub_native::supervisor::shutdown_signal())
        .await?;
    } else {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(aos_hub_native::supervisor::shutdown_signal())
        .await?;
    }
    Ok(())
}

/// for the OCI provider inventory loop so two native/hybrid replicas never
/// share static collector or seed identities.
pub(crate) fn inventory_collector_identities(hybrid: bool) -> (String, String) {
    let instance = uuid::Uuid::new_v4().simple();
    let (collector_prefix, seed_prefix) = if hybrid {
        ("hybrid-oci-inventory", "hybrid-inventory")
    } else {
        ("native-oci-inventory", "native-inventory")
    };
    (
        format!("{collector_prefix}-{instance}"),
        format!("{seed_prefix}-{instance}"),
    )
}

/// Drains bounded OCI inventory continuations under the task supervisor
/// without delaying each page batch for a minute.
///
/// Transient errors (timeouts, network blips, lock contention, 5xx) retain the
/// current continuation cursor for a 5-second retry; non-transient errors clear
/// `continuation` so a corrupt or stale cursor cannot wedge inventory forever.
fn spawn_oci_provider_inventory(
    supervisor: &aos_hub_native::supervisor::TaskSupervisor,
    controller: Arc<aos_hub_service::oci_inventory_controller::OciProviderInventoryController>,
    collector_id: String,
    idempotency_prefix: String,
) {
    supervisor.spawn_supervised("oci-provider-inventory", 60, move |ctx| {
        let controller = Arc::clone(&controller);
        let collector_id = collector_id.clone();
        let idempotency_prefix = idempotency_prefix.clone();
        async move {
            let mut continuation: Option<String> = None;

            loop {
                if ctx.is_cancelled() {
                    break;
                }
                ctx.heartbeat();
                let now = now_secs();
                let delay_seconds = match controller
                    .run_due_bounded(
                        &collector_id,
                        &format!("{idempotency_prefix}-{}", now / 60),
                        now,
                        100,
                        continuation.as_deref(),
                        aos_hub_service::oci_inventory_controller::NATIVE_OCI_INVENTORY_DISPATCH_BUDGET,
                    )
                    .await
                {
                    Ok(stats) => {
                        continuation = stats.continuation;
                        if continuation.is_some() {
                            1
                        } else {
                            60
                        }
                    }
                    Err(error) => {
                        let transient = serve_helpers::is_transient_inventory_error(&error);
                        if !transient && continuation.is_some() {
                            tracing::warn!(
                                error = %format!("{error:#}"),
                                "OCI provider inventory pass failed with non-transient error; clearing continuation cursor"
                            );
                            continuation = None;
                        } else {
                            tracing::warn!(
                                error = %format!("{error:#}"),
                                transient,
                                "OCI provider inventory pass failed"
                            );
                        }
                        5
                    }
                };
                ctx.heartbeat();

                if !ctx
                    .sleep(std::time::Duration::from_secs(delay_seconds))
                    .await
                {
                    break;
                }
            }
        }
    });
}

/// Runs one bounded invitation-credential retention pass.
async fn prune_expired_invitation_secrets(db: &Database) {
    if let Err(error) = db.prune_expired_invitation_secrets(now_secs(), 1_000).await {
        tracing::warn!(
            error = %format!("{error:#}"),
            "expired invitation cleanup failed"
        );
    }
}

/// Runs one bounded OIDC-flow retention pass.
async fn prune_expired_oidc_flows(db: &Database) {
    if let Err(error) = db.prune_expired_oidc_flows(now_secs(), 1_000).await {
        tracing::warn!(error = %format!("{error:#}"), "expired OIDC flow cleanup failed");
    }
}

/// Runs one expired-egress-nonce retention pass off the request hot path.
async fn prune_expired_egress_nonces(db: &Database) {
    if let Err(error) = db.prune_expired_egress_nonces(now_secs()).await {
        tracing::warn!(error = %format!("{error:#}"), "expired egress nonce cleanup failed");
    }
}

/// Index every registered registry, logging failures without aborting.
pub(crate) async fn index_all(
    db: &Database,
    surfaces: &dyn aos_hub_service::fetch::SurfaceProvider,
) {
    let registries = match db.list_registries().await {
        Ok(regs) => regs,
        Err(err) => {
            tracing::error!(error = %format!("{err:#}"), "listing registries");
            return;
        }
    };
    for registry in registries {
        let placement = match db
            .reconciled_surface_reader(aos_hub_db::db::SurfaceTarget::Registry(registry.id))
            .await
        {
            Ok(placement) => placement,
            Err(err) => {
                tracing::warn!(slug = %registry.slug, error = %format!("{err:#}"), "resolving authoritative index placement failed");
                continue;
            }
        };
        let fetch = match surfaces.placement_fetcher(&placement).await {
            Ok(fetch) => fetch,
            Err(err) => {
                tracing::warn!(slug = %registry.slug, placement_id = placement.id, error = %format!("{err:#}"), "opening authoritative index placement failed");
                continue;
            }
        };
        if let Err(err) = aos_hub_service::indexer::index_and_record_from_placement(
            db,
            fetch.as_ref(),
            &registry,
            Some(placement.id),
        )
        .await
        {
            tracing::warn!(slug = %registry.slug, placement_id = placement.id, error = %format!("{err:#}"), "index failed");
        }
    }
}

/// Reports whether a database URL selects a shared multi-replica SQL backend
/// that must coordinate publications through `DatabasePublishLease`.
pub(crate) fn uses_database_publish_lease(database_url: Option<&str>) -> bool {
    database_url.is_some_and(|url| {
        url.starts_with("postgres://")
            || url.starts_with("postgresql://")
            || url.starts_with("mysql://")
            || url.starts_with("mariadb://")
    })
}

/// Validates startup coordination mechanism admissibility (`RUN-1`).
///
/// Multi-process deployments (hybrid topology or shared PostgreSQL/MySQL/MariaDB
/// backends) require a durable database-backed publish lease so pointer-phase
/// transitions are fenced in SQL across replicas; process-local `InMemoryLease`
/// is admissible only for single-process SQLite deployments.
///
/// # Errors
///
/// Returns an error when a multi-process mode is wired with a non-database
/// publish lease.
pub(crate) fn validate_publish_lease_admissibility(
    hybrid: bool,
    database_url: Option<&str>,
    lease: &dyn aos_hub_service::lease::PublishLease,
) -> Result<()> {
    let manifest = build_startup_mechanism_manifest(hybrid, database_url, lease, true);
    validate_startup_mechanism_manifest(
        deployment_topology_mode_from_runtime(hybrid, database_url),
        &manifest,
    )
}

pub(crate) use aos_hub_db::coordination_manifest::{
    CoordinationMechanismDeclaration, DeploymentTopologyMode, MechanismGuardEvidence,
    MechanismKind, validate_startup_mechanism_manifest,
};

#[must_use]
pub(crate) fn deployment_topology_mode_from_runtime(
    hybrid: bool,
    database_url: Option<&str>,
) -> DeploymentTopologyMode {
    if hybrid {
        DeploymentTopologyMode::Hybrid
    } else if uses_database_publish_lease(database_url) {
        DeploymentTopologyMode::ReplicatedSql
    } else {
        DeploymentTopologyMode::SingleProcessSqlite
    }
}

/// Builds the startup coordination mechanism evidence manifest for the active
/// Native server wiring (`RUN-1`, `RUN-12`).
pub(crate) fn build_startup_mechanism_manifest(
    hybrid: bool,
    _database_url: Option<&str>,
    lease: &dyn aos_hub_service::lease::PublishLease,
    ingress_replay_db_wired: bool,
) -> Vec<CoordinationMechanismDeclaration> {
    let lease_durable = lease.is_database_backed();
    let mut mechanisms = vec![
        CoordinationMechanismDeclaration {
            name: "publish_lease",
            kind: MechanismKind::Exclusion,
            durable: lease_durable,
            guards: if lease_durable {
                vec![
                    MechanismGuardEvidence {
                        name: "publish_leases.holder_token_id",
                        observation_only: false,
                    },
                    MechanismGuardEvidence {
                        name: "publish_leases.deadline",
                        observation_only: false,
                    },
                    MechanismGuardEvidence {
                        name: "instance_config.restore_reconciliation_pending",
                        observation_only: false,
                    },
                ]
            } else {
                Vec::new()
            },
            token_carried_in_commit: lease_durable,
        },
        CoordinationMechanismDeclaration {
            name: "controller_leases",
            kind: MechanismKind::Exclusion,
            durable: true,
            guards: vec![
                MechanismGuardEvidence {
                    name: "controller_leases.lease_id",
                    observation_only: false,
                },
                MechanismGuardEvidence {
                    name: "controller_leases.generation",
                    observation_only: false,
                },
                MechanismGuardEvidence {
                    name: "controller_leases.expires_at",
                    observation_only: false,
                },
            ],
            token_carried_in_commit: true,
        },
        CoordinationMechanismDeclaration {
            name: "placement_scan_claims",
            kind: MechanismKind::Exclusion,
            durable: true,
            guards: vec![
                MechanismGuardEvidence {
                    name: "placement_scan_claims.claim_token",
                    observation_only: false,
                },
                MechanismGuardEvidence {
                    name: "placement_scan_claims.operation_resource_version",
                    observation_only: false,
                },
                MechanismGuardEvidence {
                    name: "instance_config.deployment_incarnation",
                    observation_only: false,
                },
            ],
            token_carried_in_commit: true,
        },
        CoordinationMechanismDeclaration {
            name: "worker_job_executions",
            kind: MechanismKind::Exclusion,
            durable: true,
            guards: vec![
                MechanismGuardEvidence {
                    name: "worker_job_executions.claim_token",
                    observation_only: false,
                },
                MechanismGuardEvidence {
                    name: "worker_job_executions.lease_expires_at",
                    observation_only: false,
                },
                MechanismGuardEvidence {
                    name: "instance_config.deployment_incarnation",
                    observation_only: false,
                },
            ],
            token_carried_in_commit: true,
        },
        CoordinationMechanismDeclaration {
            name: "request_rate_limiter",
            kind: MechanismKind::ProcessLocalOptimization,
            durable: false,
            guards: Vec::new(),
            token_carried_in_commit: false,
        },
    ];
    if hybrid {
        mechanisms.push(CoordinationMechanismDeclaration {
            name: "hybrid_ingress_replay",
            kind: MechanismKind::Exclusion,
            durable: ingress_replay_db_wired,
            guards: if ingress_replay_db_wired {
                vec![
                    MechanismGuardEvidence {
                        name: "egress_request_nonces.nonce",
                        observation_only: false,
                    },
                    MechanismGuardEvidence {
                        name: "instance_config.deployment_incarnation",
                        observation_only: false,
                    },
                ]
            } else {
                Vec::new()
            },
            token_carried_in_commit: ingress_replay_db_wired,
        });
    }
    mechanisms
}

#[cfg(test)]
mod publish_lease_wiring_tests {
    use std::sync::Arc;

    use aos_hub_native::db::Database;
    use aos_hub_service::lease::{DatabasePublishLease, InMemoryLease};

    use super::{
        CoordinationMechanismDeclaration, DeploymentTopologyMode, MechanismGuardEvidence,
        MechanismKind, build_startup_mechanism_manifest, uses_database_publish_lease,
        validate_publish_lease_admissibility, validate_startup_mechanism_manifest,
    };

    #[test]
    fn shared_sql_backends_wire_database_publish_lease() {
        assert!(uses_database_publish_lease(Some(
            "postgres://hub@db.internal/aos"
        )));
        assert!(uses_database_publish_lease(Some(
            "postgresql://hub@db.internal/aos"
        )));
        assert!(uses_database_publish_lease(Some(
            "mysql://hub@db.internal/aos"
        )));
        assert!(uses_database_publish_lease(Some(
            "mariadb://hub@db.internal/aos"
        )));
        assert!(!uses_database_publish_lease(Some("sqlite:///tmp/hub.db")));
        assert!(!uses_database_publish_lease(None));
    }

    #[tokio::test]
    async fn multi_process_modes_refuse_in_memory_publish_lease() {
        let in_memory = InMemoryLease::new();
        let db = Arc::new(Database::open_in_memory().await.unwrap());
        let db_lease = DatabasePublishLease::new(db);

        assert!(
            validate_publish_lease_admissibility(true, Some("postgres://hub/aos"), &in_memory)
                .is_err()
        );
        assert!(
            validate_publish_lease_admissibility(false, Some("postgres://hub/aos"), &in_memory)
                .is_err()
        );
        assert!(
            validate_publish_lease_admissibility(false, Some("mysql://hub/aos"), &in_memory)
                .is_err()
        );
        assert!(validate_publish_lease_admissibility(true, None, &in_memory).is_err());

        assert!(
            validate_publish_lease_admissibility(true, Some("postgres://hub/aos"), &db_lease)
                .is_ok()
        );
        assert!(
            validate_publish_lease_admissibility(false, Some("mysql://hub/aos"), &db_lease).is_ok()
        );
        assert!(validate_publish_lease_admissibility(false, None, &in_memory).is_ok());
        assert!(
            validate_publish_lease_admissibility(false, Some("sqlite:///tmp/hub.db"), &in_memory)
                .is_ok()
        );
    }

    #[tokio::test]
    async fn mechanism_manifest_admissibility_rejects_missing_token_observed_guard_or_unwired_replay()
     {
        let db = Arc::new(Database::open_in_memory().await.unwrap());
        let db_lease = DatabasePublishLease::new(db);

        // Hybrid without wired ingress replay DB must be refused.
        let unwired_hybrid =
            build_startup_mechanism_manifest(true, Some("postgres://hub/aos"), &db_lease, false);
        let err =
            validate_startup_mechanism_manifest(DeploymentTopologyMode::Hybrid, &unwired_hybrid)
                .unwrap_err()
                .to_string();
        assert!(err.contains("hybrid_ingress_replay"), "err: {err}");

        // Dropping token_carried_in_commit must be refused.
        let mut dropped_token =
            build_startup_mechanism_manifest(false, Some("postgres://hub/aos"), &db_lease, true);
        dropped_token[0].token_carried_in_commit = false;
        assert!(
            validate_startup_mechanism_manifest(
                DeploymentTopologyMode::ReplicatedSql,
                &dropped_token
            )
            .is_err()
        );

        // Observation-only guard must be refused.
        let observed_only = vec![CoordinationMechanismDeclaration {
            name: "observed_guard_mech",
            kind: MechanismKind::Exclusion,
            durable: true,
            guards: vec![MechanismGuardEvidence {
                name: "precheck_only",
                observation_only: true,
            }],
            token_carried_in_commit: true,
        }];
        assert!(
            validate_startup_mechanism_manifest(
                DeploymentTopologyMode::ReplicatedSql,
                &observed_only
            )
            .is_err()
        );

        // Empty guards must be refused, while process-local optimizations are tolerated.
        let no_guards = vec![CoordinationMechanismDeclaration {
            name: "unguarded_mech",
            kind: MechanismKind::Exclusion,
            durable: true,
            guards: Vec::new(),
            token_carried_in_commit: true,
        }];
        assert!(
            validate_startup_mechanism_manifest(DeploymentTopologyMode::ReplicatedSql, &no_guards)
                .is_err()
        );

        let optimization_only = vec![CoordinationMechanismDeclaration {
            name: "rate_limiter",
            kind: MechanismKind::ProcessLocalOptimization,
            durable: false,
            guards: Vec::new(),
            token_carried_in_commit: false,
        }];
        assert!(
            validate_startup_mechanism_manifest(DeploymentTopologyMode::Hybrid, &optimization_only)
                .is_ok()
        );
    }
}

#[cfg(test)]
mod direct_upload_startup_tests {
    use std::path::Path;

    use aos_hub_db::hybrid_upload::HybridUploadMode;

    use super::build_hybrid_direct_upload_runtime;

    fn write_private_file(dir: &Path, name: &str, contents: &[u8]) -> std::path::PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, contents).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        path
    }

    fn sample_profile(deployment_id: &str) -> String {
        format!(
            r#"{{
  "deployment_id": "{deployment_id}",
  "bucket_namespace": "r2-ns-1",
  "account_id": "0123456789abcdef0123456789abcdef",
  "bucket_name": "aos-hub-surfaces",
  "credential_id": "cred-1",
  "credential_generation": 1,
  "secret_version_ref": "v1",
  "checksum_algorithm": "sha256",
  "private_policy_id": "deployment-r2-private-stage",
  "clock_uncertainty_seconds": 2
}}"#
        )
    }

    #[test]
    fn direct_mode_accepts_declarative_profile_and_trims_guard_key_newline() {
        let dir = tempfile::tempdir().unwrap();
        let profile = write_private_file(
            dir.path(),
            "profile.json",
            sample_profile("deployment-1").as_bytes(),
        );
        let guard_key = write_private_file(
            dir.path(),
            "guard.key",
            b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n",
        );

        let runtime = build_hybrid_direct_upload_runtime(
            HybridUploadMode::Direct,
            "https://probe.hub.example.test",
            "https://hub.example.test",
            "deployment-1",
            b"fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
            Some(&profile),
            None,
            None,
            Some(&guard_key),
        )
        .unwrap();
        assert!(runtime.is_some());
    }

    #[test]
    fn direct_mode_fails_fast_when_no_direct_upload_config_is_supplied() {
        let err = match build_hybrid_direct_upload_runtime(
            HybridUploadMode::Direct,
            "https://probe.hub.example.test",
            "https://hub.example.test",
            "deployment-1",
            b"fedcba9876543210fedcba9876543210",
            None,
            None,
            None,
            None,
        ) {
            Ok(_) => panic!("expected fail-fast error"),
            Err(err) => err.to_string(),
        };
        assert!(err.contains("HUB_DIRECT_UPLOAD_PROFILE_FILE"), "{err}");
        assert!(err.contains("HUB_HYBRID_UPLOAD_MODE=worker_proxy"), "{err}");
    }

    #[test]
    fn worker_proxy_mode_allows_omitting_direct_upload_files() {
        let runtime = build_hybrid_direct_upload_runtime(
            HybridUploadMode::WorkerProxy,
            "https://probe.hub.example.test",
            "https://hub.example.test",
            "deployment-1",
            b"fedcba9876543210fedcba9876543210",
            None,
            None,
            None,
            None,
        )
        .unwrap();
        assert!(runtime.is_none());
    }

    #[test]
    fn rejects_partial_conflicting_reused_key_or_mismatched_deployment_configs() {
        let dir = tempfile::tempdir().unwrap();
        let profile = write_private_file(
            dir.path(),
            "profile.json",
            sample_profile("deployment-1").as_bytes(),
        );
        let wrong_deployment_profile = write_private_file(
            dir.path(),
            "wrong.json",
            sample_profile("deployment-2").as_bytes(),
        );
        let storage_key = b"fedcba9876543210fedcba9876543210";
        let guard_key = write_private_file(
            dir.path(),
            "guard.key",
            b"0123456789abcdef0123456789abcdef",
        );
        let reused_guard_key = write_private_file(
            dir.path(),
            "reused.key",
            b"fedcba9876543210fedcba9876543210\n",
        );
        let dummy = write_private_file(dir.path(), "dummy.json", b"{}");

        // Profile without guard key.
        assert!(
            build_hybrid_direct_upload_runtime(
                HybridUploadMode::Direct,
                "https://probe.hub.example.test",
                "https://hub.example.test",
                "deployment-1",
                storage_key,
                Some(&profile),
                None,
                None,
                None,
            )
            .is_err()
        );

        // Guard key alone.
        assert!(
            build_hybrid_direct_upload_runtime(
                HybridUploadMode::Direct,
                "https://probe.hub.example.test",
                "https://hub.example.test",
                "deployment-1",
                storage_key,
                None,
                None,
                None,
                Some(&guard_key),
            )
            .is_err()
        );

        // Mixing declarative profile with acceptance file.
        assert!(
            build_hybrid_direct_upload_runtime(
                HybridUploadMode::Direct,
                "https://probe.hub.example.test",
                "https://hub.example.test",
                "deployment-1",
                storage_key,
                Some(&profile),
                Some(&dummy),
                Some(&dummy),
                Some(&guard_key),
            )
            .is_err()
        );

        // Reused storage key as guard key (even with trailing newline).
        assert!(
            build_hybrid_direct_upload_runtime(
                HybridUploadMode::Direct,
                "https://probe.hub.example.test",
                "https://hub.example.test",
                "deployment-1",
                storage_key,
                Some(&profile),
                None,
                None,
                Some(&reused_guard_key),
            )
            .is_err()
        );

        // Deployment ID mismatch in profile.
        assert!(
            build_hybrid_direct_upload_runtime(
                HybridUploadMode::Direct,
                "https://probe.hub.example.test",
                "https://hub.example.test",
                "deployment-1",
                storage_key,
                Some(&wrong_deployment_profile),
                None,
                None,
                Some(&guard_key),
            )
            .is_err()
        );
    }
}
