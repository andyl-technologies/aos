//! `terraned` — Terrane HTTP/HTTPS gateway and protocol surfaces daemon.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoHttpBuilder;
use hyper_util::service::TowerToHyperService;
use terrane_authz::TokenBundle;
use terrane_config::{StoreUrl, parse_config_toml, parse_store_url, problems};
use terrane_edge::sigv4::SigV4Config;
use terrane_format::domain::Domain;
use terrane_format::records::StoreRecord;
use terrane_store::backend::{ObjectStore, TypedStore};
use terrane_store::clock::{NonceSource, OsNonceSource, SystemClock};
use terrane_store::fs::FsStore;
use terrane_store::memory::MemoryBucket;
use terrane_store::s3::{S3Config, S3Credentials, S3Store};
use terraned::{
    DEFAULT_REAPI_UNIX_MODE, DynStore, ReapiUnixPeerPolicy, TerranedConfig, TerranedService,
    bind_reapi_unix_listener, build_router, load_tls_acceptor, serve_reapi_unix,
    validate_reapi_unix_mode,
};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio_rustls::TlsAcceptor;

/// Default background store refresh interval in seconds (`TERRANE_REFRESH_INTERVAL_SECS`).
const DEFAULT_REFRESH_INTERVAL_SECS: u64 = 15;

/// Maximum time allowed for a client TLS handshake before closing the socket.
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// Maximum number of concurrent accepted client TCP connections.
const MAX_CONCURRENT_CONNECTIONS: usize = 1024;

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

fn gcs_credentials_from_env() -> Option<S3Credentials> {
    if let (Some(access_key_id), Some(secret_access_key)) = (
        read_env_nonempty("GCS_ACCESS_KEY_ID"),
        read_env_nonempty("GCS_SECRET_ACCESS_KEY"),
    ) {
        return Some(S3Credentials {
            access_key_id,
            secret_access_key,
            session_token: read_env_nonempty("GCS_SESSION_TOKEN"),
        });
    }
    aws_credentials_from_env()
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
    reapi_unix_socket: Option<String>,
    reapi_unix_mode: u32,
    reapi_unix_allowed_uids: Vec<u32>,
    reapi_unix_allowed_gids: Vec<u32>,
    reapi_domain_tokens: BTreeMap<Domain, String>,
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
            "Usage: terraned --config <PATH> [--reapi-unix-socket <PATH>] [--reapi-unix-mode <OCTAL>] [--reapi-unix-allowed-uid <UID>]... [--reapi-unix-allowed-gid <GID>]... [--reapi-domain-token <DOMAIN>=<PATH>]..."
        );
        return Ok(None);
    }
    let mut config_path: Option<String> = None;
    let mut reapi_unix_socket: Option<String> = None;
    let mut reapi_unix_mode: u32 = DEFAULT_REAPI_UNIX_MODE;
    let mut reapi_unix_allowed_uids: Vec<u32> = Vec::new();
    let mut reapi_unix_allowed_gids: Vec<u32> = Vec::new();
    let mut reapi_domain_tokens: BTreeMap<Domain, String> = BTreeMap::new();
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
        } else {
            return Err(format!("unknown argument: {}", args[idx]));
        }
    }
    validate_reapi_unix_mode(reapi_unix_mode)?;
    let Some(path) = config_path else {
        return Err("missing required flag --config <PATH>".to_owned());
    };
    Ok(Some(CliArgs {
        config_path: path,
        reapi_unix_socket,
        reapi_unix_mode,
        reapi_unix_allowed_uids,
        reapi_unix_allowed_gids,
        reapi_domain_tokens,
    }))
}

async fn open_home_store(
    location: &str,
    nonces: &dyn NonceSource,
) -> Result<OpenedHomeStore, String> {
    if location == "memory://" {
        let backend: Arc<dyn ObjectStore> = Arc::new(MemoryBucket::new());
        let store = TypedStore::open_create_only(DynStore(backend), "", nonces)
            .await
            .map_err(|err| format!("open memory store: {err}"))?;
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
            let fs_store = FsStore::open(path)
                .map_err(|err| format!("open filesystem store {location}: {err}"))?;
            let backend: Arc<dyn ObjectStore> = Arc::new(fs_store);
            let store = TypedStore::open_create_only(DynStore(backend), "", nonces)
                .await
                .map_err(|err| format!("probe filesystem store {location}: {err}"))?;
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
            let store = TypedStore::open_create_only(DynStore(backend), "", nonces)
                .await
                .map_err(|err| format!("probe S3 store {location}: {err}"))?;
            Ok(OpenedHomeStore {
                store,
                sigv4,
                sigv4_prefix,
            })
        }
        StoreUrl::Gs { bucket, prefix } => {
            let custom_endpoint = read_env_nonempty("GCS_ENDPOINT_URL")
                .or_else(|| read_env_nonempty("AWS_ENDPOINT_URL"));
            let mut s3_cfg =
                S3Config::for_gcs(bucket.clone(), prefix.clone(), custom_endpoint, None)
                    .map_err(|err| format!("configure GCS S3-interop store {location}: {err}"))?;
            if let Some(region) = read_env_nonempty("GCS_REGION")
                .or_else(|| read_env_nonempty("AWS_REGION"))
                .or_else(|| read_env_nonempty("AWS_DEFAULT_REGION"))
            {
                s3_cfg.region = region;
            }
            if let Some(creds) = gcs_credentials_from_env() {
                s3_cfg.credentials = Some(creds);
            }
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
            let store = TypedStore::open_create_only(DynStore(backend), "", nonces)
                .await
                .map_err(|err| format!("probe GCS S3-interop store {location}: {err}"))?;
            Ok(OpenedHomeStore {
                store,
                sigv4,
                sigv4_prefix,
            })
        }
        StoreUrl::Gateway(_) => Err(format!(
            "terraned home tier cannot be another gateway URL ({location})"
        )),
    }
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};

        let mut sigterm = signal(SignalKind::terminate()).ok();
        let ctrl_c = tokio::signal::ctrl_c();
        tokio::pin!(ctrl_c);

        match sigterm.as_mut() {
            Some(term) => {
                tokio::select! {
                    _ = &mut ctrl_c => {}
                    _ = term.recv() => {}
                }
            }
            None => {
                let _ = ctrl_c.await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

async fn serve_auto(
    listener: TcpListener,
    app: Router,
    tls: Option<TlsAcceptor>,
) -> Result<(), String> {
    let shutdown = wait_for_shutdown_signal();
    tokio::pin!(shutdown);

    let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
    let (conn_shutdown_tx, conn_shutdown_rx) = watch::channel(false);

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
        let tls_clone = tls.clone();
        let mut rx = conn_shutdown_rx.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let svc = TowerToHyperService::new(app_clone);
            let builder = AutoHttpBuilder::new(TokioExecutor::new());
            if let Some(acceptor) = tls_clone {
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

    // Signal active connections to shut down gracefully and drain for up to 5 seconds.
    let _ = conn_shutdown_tx.send(true);
    let total_permits = u32::try_from(MAX_CONCURRENT_CONNECTIONS).unwrap_or(u32::MAX);
    let _ = tokio::time::timeout(
        SHUTDOWN_DRAIN_TIMEOUT,
        semaphore.acquire_many(total_permits),
    )
    .await;
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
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

    let tls = match cfg.gateway.as_ref() {
        Some(gw) => match (&gw.tls_cert, &gw.tls_key) {
            (Some(cert), Some(key)) => match load_tls_acceptor(Path::new(cert), Path::new(key)) {
                Ok(acceptor) => Some(acceptor),
                Err(err) => {
                    eprintln!("terraned: {err}");
                    return ExitCode::from(2);
                }
            },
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

    let OpenedHomeStore {
        store,
        sigv4,
        sigv4_prefix,
    } = match open_home_store(home_location, nonces.as_ref()).await {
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
    gw_config.sigv4 = sigv4;
    gw_config.sigv4_prefix = sigv4_prefix;
    gw_config.reapi_domain_bundles = reapi_domain_bundles;

    let service = match TerranedService::open(gw_config, store, clock, nonces).await {
        Ok(svc) => svc,
        Err(err) => {
            eprintln!("terraned: failed to hydrate store: {err}");
            return ExitCode::from(6);
        }
    };

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let interval_secs = refresh_interval_secs();
    let refresh_handle = if interval_secs > 0 {
        let refresh_service = service.clone();
        let mut rx = shutdown_rx;
        Some(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            // Skip the immediate first tick because `TerranedService::open` just hydrated.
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

    let app = build_router(service);

    let unix_handle = if let Some(ref sock_path) = cli.reapi_unix_socket {
        let unix_listener =
            match bind_reapi_unix_listener(Path::new(sock_path), cli.reapi_unix_mode) {
                Ok(l) => l,
                Err(err) => {
                    let _ = shutdown_tx.send(true);
                    if let Some(handle) = refresh_handle {
                        let _ = handle.await;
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

    let listener = match TcpListener::bind(&address).await {
        Ok(l) => l,
        Err(err) => {
            let _ = shutdown_tx.send(true);
            if let Some(handle) = unix_handle {
                let _ = handle.await;
            }
            if let Some(handle) = refresh_handle {
                let _ = handle.await;
            }
            eprintln!("terraned: failed to bind {address}: {err}");
            return ExitCode::from(6);
        }
    };

    let serve_result = serve_auto(listener, app, tls).await;
    let _ = shutdown_tx.send(true);
    if let Some(handle) = unix_handle {
        let _ = handle.await;
    }
    if let Some(handle) = refresh_handle {
        let _ = handle.await;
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
        assert!(parsed.reapi_unix_allowed_uids.is_empty());
        assert!(parsed.reapi_unix_allowed_gids.is_empty());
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

        // Reject missing value, missing `=`, empty path, invalid domains, and duplicate domain.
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

        // Unreadable / missing path fails closed.
        let mut missing_specs = BTreeMap::new();
        missing_specs.insert(
            team_a.clone(),
            dir.path()
                .join("does-not-exist.cbor")
                .to_string_lossy()
                .into_owned(),
        );
        assert!(load_reapi_domain_bundles(&missing_specs).is_err());

        // Corrupt CBOR fails closed.
        let corrupt_path = dir.path().join("corrupt.cbor");
        fs::write(&corrupt_path, b"not-a-valid-token-bundle")
            .unwrap_or_else(|e| panic!("write corrupt bundle: {e}"));
        let mut corrupt_specs = BTreeMap::new();
        corrupt_specs.insert(team_a, corrupt_path.to_string_lossy().into_owned());
        assert!(load_reapi_domain_bundles(&corrupt_specs).is_err());
    }
}
