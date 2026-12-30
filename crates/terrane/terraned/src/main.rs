//! `terraned` — Terrane HTTP/HTTPS gateway and protocol surfaces daemon.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use hyper_util::rt::TokioIo;
use hyper_util::service::TowerToHyperService;
use terrane_authz::TokenBundle;
use terrane_config::daemon_rt::{init_tracing, sd_notify, shutdown_signal, spawn_admin_server};
use terrane_config::{
    NixSigningKey, StoreRouteConfig, StoreRouteMode, StoreUrl, parse_config_toml, parse_store_url,
    problems,
};
use terrane_edge::sigv4::SigV4Config;
use terrane_format::domain::Domain;
use terrane_format::records::StoreRecord;
use terrane_store::backend::{ObjectStore, TypedStore};
use terrane_store::clock::{NonceSource, OsNonceSource, SystemClock};
use terrane_store::fs::FsStore;
use terrane_store::gcs::{GcsJsonConfig, GcsJsonStore};
use terrane_store::memory::MemoryBucket;
use terrane_store::model::OpenMode;
use terrane_store::s3::{S3Config, S3Credentials, S3Store};
use terrane_store::scoped::{Route as ScopedRoute, ScopedStore};
use terraned::{
    DEFAULT_REAPI_UNIX_MODE, DynStore, ReapiUnixPeerPolicy, ReloadableTlsAcceptor, TerranedConfig,
    TerranedService, bind_loopback_nix_listener, bind_reapi_unix_listener, build_router,
    configure_http_builder_with, load_surface_bearer_tokens, serve_loopback_nix, serve_reapi_unix,
    validate_loopback_socket_addr, validate_reapi_unix_mode,
};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};

/// Default background store refresh interval in seconds (`TERRANE_REFRESH_INTERVAL_SECS`).
const DEFAULT_REFRESH_INTERVAL_SECS: u64 = 15;

/// Maximum time allowed for a client TLS handshake before closing the socket.
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// Maximum time spent draining active connections on SIGTERM/SIGINT.
const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

struct OpenedHomeStore {
    store: TypedStore<DynStore>,
    sigv4: Option<SigV4Config>,
    sigv4_prefix: String,
}

fn read_env_nonempty(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty())
}

fn aws_credentials_from_env() -> Option<S3Credentials> {
    let access_key_id = read_env_nonempty("AWS_ACCESS_KEY_ID")?;
    let secret_access_key = read_env_nonempty("AWS_SECRET_ACCESS_KEY")?;
    let session_token = read_env_nonempty("AWS_SESSION_TOKEN");
    Some(S3Credentials {
        access_key_id,
        secret_access_key,
        session_token,
    })
}

fn gcs_hmac_credentials_from_env() -> Option<S3Credentials> {
    let access_key_id = read_env_nonempty("GCS_ACCESS_KEY_ID")?;
    let secret_access_key = read_env_nonempty("GCS_SECRET_ACCESS_KEY")?;
    Some(S3Credentials {
        access_key_id,
        secret_access_key,
        session_token: read_env_nonempty("GCS_SESSION_TOKEN"),
    })
}

fn refresh_interval_secs() -> u64 {
    match std::env::var("TERRANE_REFRESH_INTERVAL_SECS") {
        Ok(raw) => raw
            .trim()
            .parse::<u64>()
            .unwrap_or(DEFAULT_REFRESH_INTERVAL_SECS),
        Err(_) => DEFAULT_REFRESH_INTERVAL_SECS,
    }
}

#[derive(Debug, PartialEq, Eq)]
struct CliArgs {
    config_path: String,
    read_only: bool,
    admin_address: Option<String>,
    reapi_unix_socket: Option<String>,
    reapi_unix_mode: u32,
    reapi_unix_allowed_uids: Vec<u32>,
    reapi_unix_allowed_gids: Vec<u32>,
    reapi_domain_tokens: BTreeMap<Domain, String>,
    loopback_nix_listener: Option<String>,
    write_gateway: Option<String>,
    write_gateway_bearer_token: Option<String>,
    surface_bearer_token_file: Option<String>,
    public_url: Option<String>,
    nix_signing_key_file: Option<String>,
}

fn parse_reapi_domain(raw: &str) -> Result<Domain, String> {
    if raw == "public" {
        return Ok(Domain::Public);
    }
    if let Some(priv_name) = raw.strip_prefix("private/") {
        return Domain::private_from_str(priv_name)
            .map_err(|_| format!("invalid domain `{raw}` for --reapi-domain-token"));
    }
    Err(format!(
        "invalid domain `{raw}` for --reapi-domain-token (expected `public` or `private/<name>`)"
    ))
}

fn parse_reapi_domain_token(raw: &str) -> Result<(Domain, String), String> {
    let Some((domain_str, path)) = raw.split_once('=') else {
        return Err(format!(
            "invalid --reapi-domain-token value `{raw}` (expected `<domain>=<path>`)"
        ));
    };
    if path.is_empty() {
        return Err(format!(
            "missing token path for --reapi-domain-token `{raw}`"
        ));
    }
    let domain = parse_reapi_domain(domain_str)?;
    Ok((domain, path.to_owned()))
}

fn insert_reapi_domain_token(map: &mut BTreeMap<Domain, String>, raw: &str) -> Result<(), String> {
    let (domain, path) = parse_reapi_domain_token(raw)?;
    if map.contains_key(&domain) {
        let rendered = domain.render().unwrap_or_else(|_| format!("{domain:?}"));
        return Err(format!(
            "duplicate --reapi-domain-token specified for domain `{rendered}`"
        ));
    }
    map.insert(domain, path);
    Ok(())
}

fn load_reapi_domain_bundles(
    specs: &BTreeMap<Domain, String>,
) -> Result<BTreeMap<Domain, TokenBundle>, String> {
    let mut out = BTreeMap::new();
    for (domain, path) in specs {
        let rendered = domain.render().unwrap_or_else(|_| format!("{domain:?}"));
        let raw = fs::read(path).map_err(|err| {
            format!("failed to read --reapi-domain-token for `{rendered}` at {path}: {err}")
        })?;
        let bundle = TokenBundle::decode(&raw).map_err(|err| {
            format!("failed to decode --reapi-domain-token for `{rendered}` at {path}: {err}")
        })?;
        out.insert(domain.clone(), bundle);
    }
    Ok(out)
}

fn parse_cli_args(args: &[String]) -> Result<Option<CliArgs>, String> {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!(
            "Usage: terraned --config <PATH> [--read-only] [--admin-address <ADDR>] [--reapi-unix-socket <PATH>] [--reapi-unix-mode <OCTAL>] [--reapi-unix-allowed-uid <UID>]... [--reapi-unix-allowed-gid <GID>]... [--reapi-domain-token <DOMAIN>=<PATH>]... [--loopback-nix-listener <ADDR>] [--write-gateway <URL>] [--write-gateway-bearer-token <TOKEN>] [--surface-bearer-token-file <PATH>] [--public-url <URL>] [--nix-signing-key-file <PATH>]"
        );
        return Ok(None);
    }
    let mut config_path: Option<String> = None;
    let mut read_only = false;
    let mut admin_address: Option<String> = None;
    let mut reapi_unix_socket: Option<String> = None;
    let mut reapi_unix_mode: u32 = DEFAULT_REAPI_UNIX_MODE;
    let mut reapi_unix_allowed_uids: Vec<u32> = Vec::new();
    let mut reapi_unix_allowed_gids: Vec<u32> = Vec::new();
    let mut reapi_domain_tokens: BTreeMap<Domain, String> = BTreeMap::new();
    let mut loopback_nix_listener: Option<String> = None;
    let mut write_gateway: Option<String> = None;
    let mut write_gateway_bearer_token: Option<String> = None;
    let mut surface_bearer_token_file: Option<String> = None;
    let mut public_url: Option<String> = None;
    let mut nix_signing_key_file: Option<String> = None;
    let mut idx = 0;
    while idx < args.len() {
        if let Some(val) = args[idx].strip_prefix("--config=") {
            config_path = Some(val.to_owned());
            idx += 1;
        } else if args[idx] == "--config" {
            let Some(val) = args.get(idx + 1) else {
                return Err("missing value for --config".to_owned());
            };
            config_path = Some(val.clone());
            idx += 2;
        } else if args[idx] == "--read-only" {
            read_only = true;
            idx += 1;
        } else if let Some(val) = args[idx].strip_prefix("--admin-address=") {
            admin_address = Some(val.to_owned());
            idx += 1;
        } else if args[idx] == "--admin-address" {
            let Some(val) = args.get(idx + 1) else {
                return Err("missing value for --admin-address".to_owned());
            };
            admin_address = Some(val.clone());
            idx += 2;
        } else if let Some(val) = args[idx].strip_prefix("--reapi-unix-socket=") {
            reapi_unix_socket = Some(val.to_owned());
            idx += 1;
        } else if args[idx] == "--reapi-unix-socket" {
            let Some(val) = args.get(idx + 1) else {
                return Err("missing value for --reapi-unix-socket".to_owned());
            };
            reapi_unix_socket = Some(val.clone());
            idx += 2;
        } else if let Some(val) = args[idx].strip_prefix("--reapi-unix-mode=") {
            reapi_unix_mode = u32::from_str_radix(val.trim_start_matches("0o"), 8)
                .map_err(|_| format!("invalid octal mode for --reapi-unix-mode: {val}"))?;
            idx += 1;
        } else if args[idx] == "--reapi-unix-mode" {
            let Some(val) = args.get(idx + 1) else {
                return Err("missing value for --reapi-unix-mode".to_owned());
            };
            reapi_unix_mode = u32::from_str_radix(val.trim_start_matches("0o"), 8)
                .map_err(|_| format!("invalid octal mode for --reapi-unix-mode: {val}"))?;
            idx += 2;
        } else if let Some(val) = args[idx].strip_prefix("--reapi-unix-allowed-uid=") {
            let uid = val
                .parse::<u32>()
                .map_err(|_| format!("invalid UID for --reapi-unix-allowed-uid: {val}"))?;
            reapi_unix_allowed_uids.push(uid);
            idx += 1;
        } else if args[idx] == "--reapi-unix-allowed-uid" {
            let Some(val) = args.get(idx + 1) else {
                return Err("missing value for --reapi-unix-allowed-uid".to_owned());
            };
            let uid = val
                .parse::<u32>()
                .map_err(|_| format!("invalid UID for --reapi-unix-allowed-uid: {val}"))?;
            reapi_unix_allowed_uids.push(uid);
            idx += 2;
        } else if let Some(val) = args[idx].strip_prefix("--reapi-unix-allowed-gid=") {
            let gid = val
                .parse::<u32>()
                .map_err(|_| format!("invalid GID for --reapi-unix-allowed-gid: {val}"))?;
            reapi_unix_allowed_gids.push(gid);
            idx += 1;
        } else if args[idx] == "--reapi-unix-allowed-gid" {
            let Some(val) = args.get(idx + 1) else {
                return Err("missing value for --reapi-unix-allowed-gid".to_owned());
            };
            let gid = val
                .parse::<u32>()
                .map_err(|_| format!("invalid GID for --reapi-unix-allowed-gid: {val}"))?;
            reapi_unix_allowed_gids.push(gid);
            idx += 2;
        } else if let Some(val) = args[idx].strip_prefix("--reapi-domain-token=") {
            insert_reapi_domain_token(&mut reapi_domain_tokens, val)?;
            idx += 1;
        } else if args[idx] == "--reapi-domain-token" {
            let Some(val) = args.get(idx + 1) else {
                return Err("missing value for --reapi-domain-token".to_owned());
            };
            insert_reapi_domain_token(&mut reapi_domain_tokens, val)?;
            idx += 2;
        } else if let Some(val) = args[idx].strip_prefix("--loopback-nix-listener=") {
            loopback_nix_listener = Some(val.to_owned());
            idx += 1;
        } else if args[idx] == "--loopback-nix-listener" {
            let Some(val) = args.get(idx + 1) else {
                return Err("missing value for --loopback-nix-listener".to_owned());
            };
            loopback_nix_listener = Some(val.clone());
            idx += 2;
        } else if let Some(val) = args[idx].strip_prefix("--write-gateway=") {
            write_gateway = Some(val.to_owned());
            idx += 1;
        } else if args[idx] == "--write-gateway" {
            let Some(val) = args.get(idx + 1) else {
                return Err("missing value for --write-gateway".to_owned());
            };
            write_gateway = Some(val.clone());
            idx += 2;
        } else if let Some(val) = args[idx].strip_prefix("--write-gateway-bearer-token=") {
            write_gateway_bearer_token = Some(val.to_owned());
            idx += 1;
        } else if args[idx] == "--write-gateway-bearer-token" {
            let Some(val) = args.get(idx + 1) else {
                return Err("missing value for --write-gateway-bearer-token".to_owned());
            };
            write_gateway_bearer_token = Some(val.clone());
            idx += 2;
        } else if let Some(val) = args[idx].strip_prefix("--surface-bearer-token-file=") {
            surface_bearer_token_file = Some(val.to_owned());
            idx += 1;
        } else if args[idx] == "--surface-bearer-token-file" {
            let Some(val) = args.get(idx + 1) else {
                return Err("missing value for --surface-bearer-token-file".to_owned());
            };
            surface_bearer_token_file = Some(val.clone());
            idx += 2;
        } else if let Some(val) = args[idx].strip_prefix("--public-url=") {
            public_url = Some(val.to_owned());
            idx += 1;
        } else if args[idx] == "--public-url" {
            let Some(val) = args.get(idx + 1) else {
                return Err("missing value for --public-url".to_owned());
            };
            public_url = Some(val.clone());
            idx += 2;
        } else if let Some(val) = args[idx].strip_prefix("--nix-signing-key-file=") {
            nix_signing_key_file = Some(val.to_owned());
            idx += 1;
        } else if args[idx] == "--nix-signing-key-file" {
            let Some(val) = args.get(idx + 1) else {
                return Err("missing value for --nix-signing-key-file".to_owned());
            };
            nix_signing_key_file = Some(val.clone());
            idx += 2;
        } else {
            return Err(format!("unknown argument: {}", args[idx]));
        }
    }
    validate_reapi_unix_mode(reapi_unix_mode)?;
    if let Some(ref addr) = loopback_nix_listener {
        validate_loopback_socket_addr(addr)?;
    }
    let Some(path) = config_path else {
        return Err("missing required flag --config <PATH>".to_owned());
    };
    Ok(Some(CliArgs {
        config_path: path,
        read_only,
        admin_address,
        reapi_unix_socket,
        reapi_unix_mode,
        reapi_unix_allowed_uids,
        reapi_unix_allowed_gids,
        reapi_domain_tokens,
        loopback_nix_listener,
        write_gateway,
        write_gateway_bearer_token,
        surface_bearer_token_file,
        public_url,
        nix_signing_key_file,
    }))
}

fn map_route_mode(mode: StoreRouteMode, read_only: bool) -> OpenMode {
    if read_only {
        return OpenMode::ReadOnly;
    }
    match mode {
        StoreRouteMode::ReadWrite => OpenMode::ReadWrite,
        StoreRouteMode::CreateSwap => OpenMode::CreateSwap,
        StoreRouteMode::CreateOnly => OpenMode::CreateOnly,
        StoreRouteMode::ReadOnly => OpenMode::ReadOnly,
    }
}

fn wrap_with_catalog_routes(
    backend: Arc<dyn ObjectStore>,
    routes: &[StoreRouteConfig],
    read_only: bool,
) -> Result<Arc<dyn ObjectStore>, String> {
    if routes.is_empty() {
        return Ok(backend);
    }
    let mut scoped_routes = Vec::with_capacity(routes.len());
    let mut backends: BTreeMap<String, DynStore> = BTreeMap::new();
    for rt in routes {
        let prefix = std::str::from_utf8(&rt.prefix)
            .map_err(|_| "non-UTF8 prefix in [catalog].routes".to_owned())?
            .to_owned();
        scoped_routes.push(ScopedRoute {
            prefix,
            cred: rt.cred.clone(),
            bucket: rt.bucket.clone(),
            mode: map_route_mode(rt.mode, read_only),
        });
        backends
            .entry(rt.bucket.clone())
            .or_insert_with(|| DynStore(Arc::clone(&backend)));
    }
    let scoped = ScopedStore::new(scoped_routes, backends);
    if !scoped.is_well_formed() {
        return Err("invalid [catalog].routes routing table".to_owned());
    }
    Ok(Arc::new(scoped))
}

async fn open_typed_store(
    backend: Arc<dyn ObjectStore>,
    location: &str,
    read_only: bool,
    routes: &[StoreRouteConfig],
    nonces: &dyn NonceSource,
) -> Result<TypedStore<DynStore>, String> {
    let effective_backend = wrap_with_catalog_routes(backend, routes, read_only)?;
    if read_only {
        Ok(TypedStore::open_read_only(DynStore(effective_backend)))
    } else if !routes.is_empty() {
        // When prefix routes are configured, route enforcement governs per-prefix
        // capability modes; avoid assuming root `PROBE/` is writable if root is read-only.
        Ok(TypedStore::from_parts(
            DynStore(effective_backend),
            OpenMode::CreateOnly,
        ))
    } else {
        TypedStore::open_create_only(DynStore(effective_backend), "", nonces)
            .await
            .map_err(|err| format!("probe store {location}: {err}"))
    }
}

async fn open_home_store(
    location: &str,
    read_only: bool,
    routes: &[StoreRouteConfig],
    nonces: &dyn NonceSource,
) -> Result<OpenedHomeStore, String> {
    if location == "memory://" {
        let backend: Arc<dyn ObjectStore> = Arc::new(MemoryBucket::new());
        let store = open_typed_store(backend, location, read_only, routes, nonces).await?;
        return Ok(OpenedHomeStore {
            store,
            sigv4: None,
            sigv4_prefix: String::new(),
        });
    }
    let Some(parsed) = parse_store_url(location) else {
        return Err(format!("unsupported home tier URL: {location}"));
    };
    match parsed {
        StoreUrl::File(path) => {
            let fs_store = if read_only {
                FsStore::open_read_only(path)
            } else {
                FsStore::open(path)
            }
            .map_err(|err| format!("open filesystem store {location}: {err}"))?;
            let backend: Arc<dyn ObjectStore> = Arc::new(fs_store);
            let store = open_typed_store(backend, location, read_only, routes, nonces).await?;
            Ok(OpenedHomeStore {
                store,
                sigv4: None,
                sigv4_prefix: String::new(),
            })
        }
        StoreUrl::S3 { bucket, prefix } => {
            let region = read_env_nonempty("AWS_REGION")
                .or_else(|| read_env_nonempty("AWS_DEFAULT_REGION"))
                .unwrap_or_else(|| "us-east-1".to_owned());
            let endpoint_url = read_env_nonempty("AWS_ENDPOINT_URL");
            let force_path_style = endpoint_url.is_some();
            let credentials = aws_credentials_from_env();
            let sigv4 = credentials.as_ref().map(|creds| SigV4Config {
                endpoint: endpoint_url
                    .clone()
                    .unwrap_or_else(|| format!("https://s3.{region}.amazonaws.com")),
                bucket: bucket.clone(),
                region: region.clone(),
                access_key_id: creds.access_key_id.clone(),
                secret_access_key: creds.secret_access_key.clone(),
                session_token: creds.session_token.clone(),
                path_style: force_path_style,
            });
            let sigv4_prefix = prefix.clone();
            let mut s3_cfg = S3Config::for_s3(bucket, prefix, region);
            s3_cfg.endpoint_url = endpoint_url;
            s3_cfg.force_path_style = force_path_style;
            s3_cfg.credentials = credentials;
            let s3_store = S3Store::from_config(s3_cfg).await;
            let backend: Arc<dyn ObjectStore> = Arc::new(s3_store);
            let store = open_typed_store(backend, location, read_only, routes, nonces).await?;
            Ok(OpenedHomeStore {
                store,
                sigv4,
                sigv4_prefix,
            })
        }
        StoreUrl::Gs { bucket, prefix } => {
            // Prefer native keyless `GcsJsonStore` (ADC / GCE Metadata / WIF)
            // unless `GCS_ACCESS_KEY_ID` explicitly requests S3-interop HMAC mode.
            if let Some(hmac_creds) = gcs_hmac_credentials_from_env() {
                let custom_endpoint = read_env_nonempty("GCS_ENDPOINT_URL")
                    .or_else(|| read_env_nonempty("AWS_ENDPOINT_URL"));
                let mut s3_cfg =
                    S3Config::for_gcs(bucket.clone(), prefix.clone(), custom_endpoint, None)
                        .map_err(|err| {
                            format!("configure GCS S3-interop store {location}: {err}")
                        })?;
                if let Some(region) = read_env_nonempty("GCS_REGION")
                    .or_else(|| read_env_nonempty("AWS_REGION"))
                    .or_else(|| read_env_nonempty("AWS_DEFAULT_REGION"))
                {
                    s3_cfg.region = region;
                }
                s3_cfg.credentials = Some(hmac_creds);
                let sigv4_endpoint = s3_cfg
                    .endpoint_url
                    .clone()
                    .unwrap_or_else(|| terrane_store::s3::GCS_XML_ENDPOINT.to_owned());
                let sigv4 = s3_cfg.credentials.as_ref().map(|creds| SigV4Config {
                    endpoint: sigv4_endpoint,
                    bucket,
                    region: s3_cfg.region.clone(),
                    access_key_id: creds.access_key_id.clone(),
                    secret_access_key: creds.secret_access_key.clone(),
                    session_token: creds.session_token.clone(),
                    path_style: true,
                });
                let sigv4_prefix = prefix;
                let s3_store = S3Store::from_config(s3_cfg).await;
                let backend: Arc<dyn ObjectStore> = Arc::new(s3_store);
                let store = open_typed_store(backend, location, read_only, routes, nonces).await?;
                Ok(OpenedHomeStore {
                    store,
                    sigv4,
                    sigv4_prefix,
                })
            } else {
                let mut gcs_cfg = GcsJsonConfig::new(bucket, prefix);
                if let Some(ep) = read_env_nonempty("GCS_JSON_ENDPOINT")
                    .or_else(|| read_env_nonempty("GCS_ENDPOINT_URL"))
                {
                    gcs_cfg = gcs_cfg.with_endpoint(ep);
                }
                let gcs_store = GcsJsonStore::with_default_auth(gcs_cfg)
                    .map_err(|err| format!("configure GCS JSON API store {location}: {err}"))?;
                let backend: Arc<dyn ObjectStore> = Arc::new(gcs_store);
                let store = open_typed_store(backend, location, read_only, routes, nonces).await?;
                Ok(OpenedHomeStore {
                    store,
                    sigv4: None,
                    sigv4_prefix: String::new(),
                })
            }
        }
        StoreUrl::Gateway(_) => Err(format!(
            "terraned home tier cannot be another gateway URL ({location})"
        )),
    }
}

struct ServerConnectionTuning {
    max_concurrent_connections: usize,
    http1_header_read_timeout: Duration,
    http2_keep_alive_interval: Duration,
    http2_keep_alive_timeout: Duration,
}

async fn serve_auto(
    listener: TcpListener,
    app: Router,
    service: TerranedService,
    tls: Option<ReloadableTlsAcceptor>,
    tuning: ServerConnectionTuning,
) -> Result<(), String> {
    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);

    let max_conns = tuning.max_concurrent_connections.max(1);
    let semaphore = Arc::new(Semaphore::new(max_conns));
    let (conn_shutdown_tx, conn_shutdown_rx) = watch::channel(false);

    // Spawn SIGHUP live TLS certificate reloader when TLS is enabled.
    #[cfg(unix)]
    let sighup_handle = tls.clone().map(|reloadable| {
        let mut rx = conn_shutdown_rx.clone();
        tokio::spawn(async move {
            use tokio::signal::unix::{SignalKind, signal};
            let Ok(mut sighup) = signal(SignalKind::hangup()) else {
                return;
            };
            loop {
                tokio::select! {
                    biased;
                    _ = rx.changed() => break,
                    maybe = sighup.recv() => {
                        if maybe.is_none() {
                            break;
                        }
                        match reloadable.reload() {
                            Ok(()) => tracing::info!("reloaded TLS certificate on SIGHUP"),
                            Err(err) => tracing::warn!(
                                error = %err,
                                "failed to reload TLS certificate on SIGHUP; retaining previous cert"
                            ),
                        }
                    }
                }
            }
        })
    });

    loop {
        let permit = tokio::select! {
            biased;
            () = &mut shutdown => break,
            res = Arc::clone(&semaphore).acquire_owned() => match res {
                Ok(p) => p,
                Err(_) => break,
            },
        };

        let stream = tokio::select! {
            biased;
            () = &mut shutdown => {
                drop(permit);
                break;
            }
            accepted = listener.accept() => {
                let (stream, _peer) = accepted.map_err(|err| format!("accept failed: {err}"))?;
                stream
            }
        };

        let app_clone = app.clone();
        let tls_acceptor = tls.as_ref().map(ReloadableTlsAcceptor::current);
        let conn_guard = service.track_connection();
        let mut rx = conn_shutdown_rx.clone();
        let h1_timeout = tuning.http1_header_read_timeout;
        let h2_interval = tuning.http2_keep_alive_interval;
        let h2_timeout = tuning.http2_keep_alive_timeout;
        tokio::spawn(async move {
            let _permit = permit;
            let _conn_guard = conn_guard;
            let svc = TowerToHyperService::new(app_clone);
            let builder = configure_http_builder_with(h1_timeout, h2_interval, h2_timeout);
            if let Some(acceptor) = tls_acceptor {
                let Ok(Ok(tls_stream)) =
                    tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await
                else {
                    return;
                };
                let io = TokioIo::new(tls_stream);
                let conn = builder.serve_connection(io, svc);
                tokio::pin!(conn);
                tokio::select! {
                    _ = &mut conn => {}
                    _ = rx.changed() => {
                        conn.as_mut().graceful_shutdown();
                        let _ = tokio::time::timeout(SHUTDOWN_DRAIN_TIMEOUT, &mut conn).await;
                    }
                }
            } else {
                let io = TokioIo::new(stream);
                let conn = builder.serve_connection(io, svc);
                tokio::pin!(conn);
                tokio::select! {
                    _ = &mut conn => {}
                    _ = rx.changed() => {
                        conn.as_mut().graceful_shutdown();
                        let _ = tokio::time::timeout(SHUTDOWN_DRAIN_TIMEOUT, &mut conn).await;
                    }
                }
            }
        });
    }

    // Mark not-ready, notify systemd, and drain active connections.
    service.set_ready(false);
    let _ = sd_notify("STOPPING=1");
    let _ = conn_shutdown_tx.send(true);
    let total_permits = u32::try_from(max_conns).unwrap_or(u32::MAX);
    let _ = tokio::time::timeout(
        SHUTDOWN_DRAIN_TIMEOUT,
        semaphore.acquire_many(total_permits),
    )
    .await;

    #[cfg(unix)]
    if let Some(handle) = sighup_handle {
        let _ = handle.await;
    }

    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    init_tracing(tracing::Level::INFO);

    let args: Vec<String> = std::env::args().skip(1).collect();
    let cli = match parse_cli_args(&args) {
        Ok(Some(cli)) => cli,
        Ok(None) => return ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("terraned: {msg}");
            return ExitCode::from(2);
        }
    };
    let config_path = cli.config_path;

    let reapi_domain_bundles = match load_reapi_domain_bundles(&cli.reapi_domain_tokens) {
        Ok(bundles) => bundles,
        Err(msg) => {
            eprintln!("terraned: {msg}");
            return ExitCode::from(2);
        }
    };

    let raw = match fs::read_to_string(&config_path) {
        Ok(text) => text,
        Err(err) => {
            eprintln!("terraned: failed to read {config_path}: {err}");
            return ExitCode::from(2);
        }
    };

    let cfg = match parse_config_toml(&raw) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("terraned: configuration error: {err}");
            return ExitCode::from(2);
        }
    };

    let found = problems(&cfg);
    if !found.is_empty() {
        for problem in &found {
            let (code, about) = problem.code();
            if about.is_empty() {
                eprintln!("terraned: config problem: {code}");
            } else {
                eprintln!("terraned: config problem: {code} ({})", about.join(", "));
            }
        }
        return ExitCode::from(2);
    }

    let address = cfg
        .gateway
        .as_ref()
        .map_or_else(|| "127.0.0.1:8443".to_owned(), |g| g.address.clone());
    let effective_read_only = cli.read_only || cfg.gateway.as_ref().is_some_and(|g| g.read_only);
    let effective_admin_address = cli
        .admin_address
        .or_else(|| cfg.gateway.as_ref().and_then(|g| g.admin_address.clone()));
    let effective_loopback_nix = cli.loopback_nix_listener.or_else(|| {
        cfg.gateway
            .as_ref()
            .and_then(|g| g.loopback_nix_address.clone())
    });
    if let Some(ref addr) = effective_loopback_nix
        && let Err(err) = validate_loopback_socket_addr(addr)
    {
        eprintln!("terraned: {err}");
        return ExitCode::from(2);
    }
    let effective_write_gateway = cli
        .write_gateway
        .or_else(|| cfg.gateway.as_ref().and_then(|g| g.write_gateway.clone()));
    let effective_write_gateway_token = cli
        .write_gateway_bearer_token
        .or_else(|| read_env_nonempty("TERRANE_WRITE_GATEWAY_TOKEN"));
    let effective_public_url = cli
        .public_url
        .or_else(|| cfg.gateway.as_ref().and_then(|g| g.public_url.clone()));
    let effective_bearer_tokens_path = cli.surface_bearer_token_file.or_else(|| {
        cfg.gateway
            .as_ref()
            .and_then(|g| g.surface_bearer_tokens.clone())
    });
    let loaded_bearer_tokens = match effective_bearer_tokens_path.as_deref() {
        Some(path) => match load_surface_bearer_tokens(Path::new(path)) {
            Ok(rules) => rules,
            Err(err) => {
                eprintln!("terraned: {err}");
                return ExitCode::from(2);
            }
        },
        None => Vec::new(),
    };
    let effective_nix_signing_key_file = cli.nix_signing_key_file.or_else(|| {
        cfg.gateway
            .as_ref()
            .and_then(|g| g.nix_signing_key_file.clone())
    });
    let loaded_nix_signing_key = match effective_nix_signing_key_file.as_deref() {
        Some(path) => match NixSigningKey::load_file(Path::new(path)) {
            Ok(key) => Some(key),
            Err(err) => {
                eprintln!("terraned: failed to load Nix signing key {path}: {err}");
                return ExitCode::from(2);
            }
        },
        None => None,
    };

    let tls = match cfg.gateway.as_ref() {
        Some(gw) => match (&gw.tls_cert, &gw.tls_key) {
            (Some(cert), Some(key)) => {
                match ReloadableTlsAcceptor::load(PathBuf::from(cert), PathBuf::from(key)) {
                    Ok(acceptor) => Some(acceptor),
                    Err(err) => {
                        eprintln!("terraned: {err}");
                        return ExitCode::from(2);
                    }
                }
            }
            _ => None,
        },
        None => None,
    };

    let nonces = Arc::new(OsNonceSource);
    let clock = Arc::new(SystemClock);

    let home_location = cfg
        .tiers
        .iter()
        .find(|t| t.home)
        .or_else(|| cfg.tiers.last())
        .map_or("memory://", |t| t.location.as_str());

    let catalog_routes: &[StoreRouteConfig] = cfg
        .catalog
        .as_ref()
        .map_or(&[], |cat| cat.routes.as_slice());

    let OpenedHomeStore {
        store,
        sigv4,
        sigv4_prefix,
    } = match open_home_store(
        home_location,
        effective_read_only,
        catalog_routes,
        nonces.as_ref(),
    )
    .await
    {
        Ok(opened) => opened,
        Err(err) => {
            eprintln!("terraned: {err}");
            return ExitCode::from(6);
        }
    };

    let store_uuid = match cfg
        .catalog
        .as_ref()
        .and_then(|cat| <[u8; 16]>::try_from(cat.catalog_id.as_slice()).ok())
    {
        Some(configured_id) => configured_id,
        None => match nonces.next_nonce() {
            Ok(uuid) => uuid,
            Err(err) => {
                eprintln!("terraned: failed to generate store UUID: {err}");
                return ExitCode::from(6);
            }
        },
    };
    let store_record = StoreRecord::new(store_uuid);
    let store_info = match store_record.encode() {
        Ok(bytes) => bytes,
        Err(err) => {
            eprintln!("terraned: failed to encode store record: {err}");
            return ExitCode::from(6);
        }
    };

    let mut gw_config = TerranedConfig::from_daemon_config(&cfg, store_info);
    if effective_read_only {
        gw_config.read_only = true;
        gw_config.writable = false;
    }
    if let Some(ref addr) = effective_admin_address {
        gw_config.admin_address = Some(addr.clone());
        gw_config.serve_admin_on_main = false;
    }
    gw_config.loopback_nix_address = effective_loopback_nix.clone();
    gw_config.write_gateway = effective_write_gateway;
    gw_config.write_gateway_bearer_token = effective_write_gateway_token;
    gw_config.surface_bearer_tokens = loaded_bearer_tokens;
    gw_config.public_url = effective_public_url;
    gw_config.tls_enabled = tls.is_some();
    gw_config.sigv4 = sigv4;
    gw_config.sigv4_prefix = sigv4_prefix;
    gw_config.reapi_domain_bundles = reapi_domain_bundles;
    gw_config.nix_signing_key_file = effective_nix_signing_key_file;
    gw_config.nix_signing_key = loaded_nix_signing_key;

    let server_tuning = ServerConnectionTuning {
        max_concurrent_connections: gw_config.max_concurrent_connections,
        http1_header_read_timeout: gw_config.http1_header_read_timeout,
        http2_keep_alive_interval: gw_config.http2_keep_alive_interval,
        http2_keep_alive_timeout: gw_config.http2_keep_alive_timeout,
    };

    let service = match TerranedService::open(gw_config, store, clock, nonces).await {
        Ok(svc) => svc,
        Err(err) => {
            eprintln!("terraned: failed to initialize gateway store metadata: {err}");
            return ExitCode::from(6);
        }
    };

    // Optional dedicated admin HTTP listener (`/healthz`, `/readyz`, `/metrics`).
    let admin_handle = if let Some(ref admin_addr_str) = effective_admin_address {
        let parsed_addr: SocketAddr = match admin_addr_str.parse() {
            Ok(a) => a,
            Err(err) => {
                eprintln!("terraned: invalid --admin-address `{admin_addr_str}`: {err}");
                return ExitCode::from(2);
            }
        };
        let metrics_svc = service.clone();
        match spawn_admin_server(parsed_addr, service.readiness_flag(), move || {
            metrics_svc.render_prometheus_metrics()
        })
        .await
        {
            Ok(handle) => Some(handle),
            Err(err) => {
                eprintln!("terraned: failed to bind admin server {admin_addr_str}: {err}");
                return ExitCode::from(6);
            }
        }
    } else {
        None
    };

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let interval_secs = refresh_interval_secs();
    let refresh_handle = if interval_secs > 0 {
        let refresh_service = service.clone();
        let mut rx = shutdown_rx;
        Some(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            ticker.tick().await;
            loop {
                tokio::select! {
                    biased;
                    _ = rx.changed() => break,
                    _ = ticker.tick() => {
                        if let Err(err) = refresh_service.refresh_from_store().await {
                            tracing::warn!("background store refresh failed: {err}");
                        }
                    }
                }
            }
        }))
    } else {
        None
    };

    let app = build_router(service.clone());

    let unix_handle = if let Some(ref sock_path) = cli.reapi_unix_socket {
        let unix_listener =
            match bind_reapi_unix_listener(Path::new(sock_path), cli.reapi_unix_mode) {
                Ok(l) => l,
                Err(err) => {
                    let _ = shutdown_tx.send(true);
                    if let Some(handle) = refresh_handle {
                        let _ = handle.await;
                    }
                    if let Some(admin) = admin_handle {
                        admin.shutdown().await;
                    }
                    eprintln!("terraned: {err}");
                    return ExitCode::from(6);
                }
            };
        let peer_policy = ReapiUnixPeerPolicy {
            allowed_uids: cli.reapi_unix_allowed_uids,
            allowed_gids: cli.reapi_unix_allowed_gids,
        };
        let unix_app = app.clone();
        let unix_rx = shutdown_tx.subscribe();
        Some(tokio::spawn(async move {
            serve_reapi_unix(unix_listener, unix_app, peer_policy, unix_rx).await
        }))
    } else {
        None
    };

    let loopback_nix_handle = if let Some(ref loopback_addr) = effective_loopback_nix {
        let loopback_listener = match bind_loopback_nix_listener(loopback_addr).await {
            Ok(l) => l,
            Err(err) => {
                let _ = shutdown_tx.send(true);
                if let Some(handle) = unix_handle {
                    let _ = handle.await;
                }
                if let Some(handle) = refresh_handle {
                    let _ = handle.await;
                }
                if let Some(admin) = admin_handle {
                    admin.shutdown().await;
                }
                eprintln!("terraned: {err}");
                return ExitCode::from(6);
            }
        };
        let nix_service = service.clone();
        let loopback_rx = shutdown_tx.subscribe();
        Some(tokio::spawn(async move {
            serve_loopback_nix(loopback_listener, nix_service, loopback_rx).await
        }))
    } else {
        None
    };

    let listener = match TcpListener::bind(&address).await {
        Ok(l) => l,
        Err(err) => {
            let _ = shutdown_tx.send(true);
            if let Some(handle) = loopback_nix_handle {
                let _ = handle.await;
            }
            if let Some(handle) = unix_handle {
                let _ = handle.await;
            }
            if let Some(handle) = refresh_handle {
                let _ = handle.await;
            }
            if let Some(admin) = admin_handle {
                admin.shutdown().await;
            }
            eprintln!("terraned: failed to bind {address}: {err}");
            return ExitCode::from(6);
        }
    };

    let _ = sd_notify("READY=1");
    tracing::info!(
        listen = %address,
        read_only = effective_read_only,
        admin_address = ?effective_admin_address,
        loopback_nix = ?effective_loopback_nix,
        "terraned listening"
    );

    let serve_result = serve_auto(listener, app, service.clone(), tls, server_tuning).await;
    let _ = shutdown_tx.send(true);
    if let Some(handle) = loopback_nix_handle {
        let _ = handle.await;
    }
    if let Some(handle) = unix_handle {
        let _ = handle.await;
    }
    if let Some(handle) = refresh_handle {
        let _ = handle.await;
    }
    // Flush buffered `ns = "access"` LRU touches cleanly before exiting.
    service.flush_access_touches().await;
    if let Some(admin) = admin_handle {
        admin.shutdown().await;
    }

    if let Err(err) = serve_result {
        eprintln!("terraned: server error: {err}");
        return ExitCode::from(6);
    }

    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to_args(raw: &[&str]) -> Vec<String> {
        raw.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn cli_args_defaults_reapi_unix_mode_to_0660() {
        let parsed = parse_cli_args(&to_args(&["--config", "/etc/terrane/config.toml"]))
            .unwrap_or_else(|e| panic!("parse_cli_args: {e}"))
            .unwrap_or_else(|| panic!("expected CliArgs"));
        assert_eq!(parsed.reapi_unix_mode, 0o660);
        assert!(!parsed.read_only);
        assert!(parsed.admin_address.is_none());
        assert!(parsed.reapi_unix_allowed_uids.is_empty());
        assert!(parsed.reapi_unix_allowed_gids.is_empty());
    }

    #[test]
    fn cli_args_parses_read_only_and_admin_address() {
        let parsed = parse_cli_args(&to_args(&[
            "--config",
            "/etc/terrane/config.toml",
            "--read-only",
            "--admin-address",
            "127.0.0.1:9090",
        ]))
        .unwrap_or_else(|e| panic!("parse_cli_args: {e}"))
        .unwrap_or_else(|| panic!("expected CliArgs"));
        assert!(parsed.read_only);
        assert_eq!(parsed.admin_address.as_deref(), Some("127.0.0.1:9090"));

        let parsed2 = parse_cli_args(&to_args(&[
            "--config=/etc/terrane/config.toml",
            "--admin-address=127.0.0.1:9091",
        ]))
        .unwrap_or_else(|e| panic!("parse_cli_args: {e}"))
        .unwrap_or_else(|| panic!("expected CliArgs"));
        assert!(!parsed2.read_only);
        assert_eq!(parsed2.admin_address.as_deref(), Some("127.0.0.1:9091"));
    }

    #[test]
    fn cli_args_rejects_world_accessible_reapi_unix_modes() {
        for mode in ["0666", "0o664", "662", "0661", "0607", "0777"] {
            let err = parse_cli_args(&to_args(&[
                "--config",
                "/etc/terrane/config.toml",
                "--reapi-unix-mode",
                mode,
            ]));
            assert!(
                err.is_err(),
                "mode {mode} with world bits must be rejected fail-closed"
            );
        }

        for mode in ["0660", "0o600", "640"] {
            let ok = parse_cli_args(&to_args(&[
                "--config",
                "/etc/terrane/config.toml",
                "--reapi-unix-mode",
                mode,
            ]));
            assert!(
                ok.is_ok(),
                "mode {mode} without world bits must be accepted"
            );
        }
    }

    #[test]
    fn cli_args_parses_repeatable_allowed_uid_and_gid() {
        let parsed = parse_cli_args(&to_args(&[
            "--config=/etc/terrane/config.toml",
            "--reapi-unix-socket",
            "/run/aos-reapi.sock",
            "--reapi-unix-mode=0660",
            "--reapi-unix-allowed-uid",
            "0",
            "--reapi-unix-allowed-uid=100",
            "--reapi-unix-allowed-gid",
            "200",
            "--reapi-unix-allowed-gid=300",
        ]))
        .unwrap_or_else(|e| panic!("parse_cli_args: {e}"))
        .unwrap_or_else(|| panic!("expected CliArgs"));

        assert_eq!(
            parsed.reapi_unix_socket.as_deref(),
            Some("/run/aos-reapi.sock")
        );
        assert_eq!(parsed.reapi_unix_mode, 0o660);
        assert_eq!(parsed.reapi_unix_allowed_uids, vec![0, 100]);
        assert_eq!(parsed.reapi_unix_allowed_gids, vec![200, 300]);

        assert!(
            parse_cli_args(&to_args(&[
                "--config",
                "/etc/terrane/config.toml",
                "--reapi-unix-allowed-uid",
                "not-a-uid",
            ]))
            .is_err()
        );
        assert!(
            parse_cli_args(&to_args(&[
                "--config",
                "/etc/terrane/config.toml",
                "--reapi-unix-allowed-gid",
                "-1",
            ]))
            .is_err()
        );
    }

    #[test]
    fn cli_args_parses_repeatable_reapi_domain_token_and_rejects_invalid_or_duplicate() {
        let parsed = parse_cli_args(&to_args(&[
            "--config",
            "/etc/terrane/config.toml",
            "--reapi-domain-token",
            "private/team-a=/etc/terrane/team-a.cbor",
            "--reapi-domain-token=public=/etc/terrane/public.cbor",
            "--reapi-domain-token",
            "private/team-b.1=/etc/terrane/team-b=extra.cbor",
        ]))
        .unwrap_or_else(|e| panic!("parse_cli_args: {e}"))
        .unwrap_or_else(|| panic!("expected CliArgs"));

        let team_a =
            Domain::private_from_str("team-a").unwrap_or_else(|e| panic!("team-a domain: {e}"));
        let team_b =
            Domain::private_from_str("team-b.1").unwrap_or_else(|e| panic!("team-b.1 domain: {e}"));
        assert_eq!(parsed.reapi_domain_tokens.len(), 3);
        assert_eq!(
            parsed.reapi_domain_tokens.get(&team_a).map(String::as_str),
            Some("/etc/terrane/team-a.cbor")
        );
        assert_eq!(
            parsed
                .reapi_domain_tokens
                .get(&Domain::Public)
                .map(String::as_str),
            Some("/etc/terrane/public.cbor")
        );
        assert_eq!(
            parsed.reapi_domain_tokens.get(&team_b).map(String::as_str),
            Some("/etc/terrane/team-b=extra.cbor")
        );

        for bad_args in [
            vec!["--config", "/etc/c.toml", "--reapi-domain-token"],
            vec![
                "--config",
                "/etc/c.toml",
                "--reapi-domain-token",
                "private/team-a",
            ],
            vec![
                "--config",
                "/etc/c.toml",
                "--reapi-domain-token",
                "private/team-a=",
            ],
            vec![
                "--config",
                "/etc/c.toml",
                "--reapi-domain-token",
                "team-a=/etc/a.cbor",
            ],
            vec![
                "--config",
                "/etc/c.toml",
                "--reapi-domain-token",
                "private/=/etc/a.cbor",
            ],
            vec![
                "--config",
                "/etc/c.toml",
                "--reapi-domain-token",
                "private/public=/etc/a.cbor",
            ],
            vec![
                "--config",
                "/etc/c.toml",
                "--reapi-domain-token",
                "private/TeamA=/etc/a.cbor",
            ],
            vec![
                "--config",
                "/etc/c.toml",
                "--reapi-domain-token",
                "private/a/b=/etc/a.cbor",
            ],
            vec![
                "--config",
                "/etc/c.toml",
                "--reapi-domain-token",
                "private/team-a=/etc/a1.cbor",
                "--reapi-domain-token=private/team-a=/etc/a2.cbor",
            ],
        ] {
            assert!(
                parse_cli_args(&to_args(&bad_args)).is_err(),
                "expected failure for {bad_args:?}"
            );
        }
    }

    #[test]
    fn load_reapi_domain_bundles_loads_valid_and_fails_closed_on_missing_or_corrupt() {
        use ed25519_dalek::SigningKey;
        use terrane_authz::{Grant, Pattern, RootBlock, Verb, issue_token_ed25519};

        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let issuer_key = SigningKey::from_bytes(&[0x51; 32]);
        let holder_key = SigningKey::from_bytes(&[0x52; 32]);
        let team_a =
            Domain::private_from_str("team-a").unwrap_or_else(|e| panic!("team-a domain: {e}"));
        let pattern = Pattern::parse(b"**").unwrap_or_else(|| panic!("pattern"));
        let token = issue_token_ed25519(
            &issuer_key,
            RootBlock {
                subject: b"team-a-writer".to_vec(),
                grants: vec![Grant {
                    domain: team_a.clone(),
                    pattern,
                    verbs: vec![Verb::Read, Verb::Commit],
                }],
                expiry: 2_000_000_000,
                holder: holder_key.verifying_key().to_bytes().to_vec(),
                claims: vec![(b"writer_id".to_vec(), b"w-team-a".to_vec())],
            },
        )
        .unwrap_or_else(|e| panic!("issue token: {e}"));
        let bundle = TokenBundle {
            token,
            secret_key: holder_key.to_bytes().to_vec(),
        };
        let encoded = bundle
            .encode()
            .unwrap_or_else(|e| panic!("encode bundle: {e}"));

        let valid_path = dir.path().join("team-a.cbor");
        fs::write(&valid_path, encoded).unwrap_or_else(|e| panic!("write valid bundle: {e}"));
        let mut specs = BTreeMap::new();
        specs.insert(team_a.clone(), valid_path.to_string_lossy().into_owned());
        let loaded =
            load_reapi_domain_bundles(&specs).unwrap_or_else(|e| panic!("load valid bundle: {e}"));
        assert_eq!(loaded.get(&team_a), Some(&bundle));

        let mut missing_specs = BTreeMap::new();
        missing_specs.insert(
            team_a.clone(),
            dir.path()
                .join("does-not-exist.cbor")
                .to_string_lossy()
                .into_owned(),
        );
        assert!(load_reapi_domain_bundles(&missing_specs).is_err());

        let corrupt_path = dir.path().join("corrupt.cbor");
        fs::write(&corrupt_path, b"not-a-valid-token-bundle")
            .unwrap_or_else(|e| panic!("write corrupt bundle: {e}"));
        let mut corrupt_specs = BTreeMap::new();
        corrupt_specs.insert(team_a, corrupt_path.to_string_lossy().into_owned());
        assert!(load_reapi_domain_bundles(&corrupt_specs).is_err());
    }

    #[test]
    fn cli_args_parses_pr6_sidecar_and_surface_flags_and_rejects_non_loopback_nix() {
        let parsed = parse_cli_args(&to_args(&[
            "--config",
            "/etc/terrane/config.toml",
            "--read-only",
            "--loopback-nix-listener",
            "127.0.0.1:8090",
            "--write-gateway=https://gw.internal:8443",
            "--write-gateway-bearer-token",
            "wg-secret",
            "--surface-bearer-token-file=/etc/terrane/bearer.json",
            "--public-url",
            "https://cache.example.org",
            "--nix-signing-key-file",
            "/etc/terrane/nix-signing.key",
        ]))
        .unwrap_or_else(|e| panic!("parse_cli_args: {e}"))
        .unwrap_or_else(|| panic!("expected CliArgs"));

        assert!(parsed.read_only);
        assert_eq!(
            parsed.loopback_nix_listener.as_deref(),
            Some("127.0.0.1:8090")
        );
        assert_eq!(
            parsed.write_gateway.as_deref(),
            Some("https://gw.internal:8443")
        );
        assert_eq!(
            parsed.write_gateway_bearer_token.as_deref(),
            Some("wg-secret")
        );
        assert_eq!(
            parsed.surface_bearer_token_file.as_deref(),
            Some("/etc/terrane/bearer.json")
        );
        assert_eq!(
            parsed.public_url.as_deref(),
            Some("https://cache.example.org")
        );
        assert_eq!(
            parsed.nix_signing_key_file.as_deref(),
            Some("/etc/terrane/nix-signing.key")
        );

        for bad_bind in ["0.0.0.0:8090", "10.0.0.1:8090", "[::]:8090", "not-an-addr"] {
            assert!(
                parse_cli_args(&to_args(&[
                    "--config",
                    "/etc/terrane/config.toml",
                    "--loopback-nix-listener",
                    bad_bind,
                ]))
                .is_err(),
                "non-loopback bind `{bad_bind}` must fail closed"
            );
        }
    }
}
