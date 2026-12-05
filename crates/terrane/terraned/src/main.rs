//! `terraned` — Terrane HTTP/HTTPS gateway and protocol surfaces daemon.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

use std::fs;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use axum::Router;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoHttpBuilder;
use hyper_util::service::TowerToHyperService;
use terrane_config::{StoreUrl, parse_config_toml, parse_store_url, problems};
use terrane_format::records::StoreRecord;
use terrane_store::backend::{ObjectStore, TypedStore};
use terrane_store::clock::{NonceSource, OsNonceSource, SystemClock};
use terrane_store::fs::FsStore;
use terrane_store::memory::MemoryBucket;
use terrane_store::s3::{S3Config, S3Store};
use terraned::{DynStore, TerranedConfig, TerranedService, build_router, load_tls_acceptor};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

fn parse_config_path(args: &[String]) -> Result<Option<String>, String> {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("Usage: terraned --config <PATH>");
        return Ok(None);
    }
    let mut config_path: Option<String> = None;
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
        } else {
            return Err(format!("unknown argument: {}", args[idx]));
        }
    }
    let Some(path) = config_path else {
        return Err("missing required flag --config <PATH>".to_owned());
    };
    Ok(Some(path))
}

async fn open_home_store(
    location: &str,
    nonces: &dyn NonceSource,
) -> Result<TypedStore<DynStore>, String> {
    if location == "memory://" {
        let backend: Arc<dyn ObjectStore> = Arc::new(MemoryBucket::new());
        return TypedStore::open(DynStore(backend), nonces)
            .await
            .map_err(|err| format!("open memory store: {err}"));
    }
    let Some(parsed) = parse_store_url(location) else {
        return Err(format!("unsupported home tier URL: {location}"));
    };
    match parsed {
        StoreUrl::File(path) => {
            let fs_store = FsStore::open(path)
                .map_err(|err| format!("open filesystem store {location}: {err}"))?;
            let backend: Arc<dyn ObjectStore> = Arc::new(fs_store);
            TypedStore::open(DynStore(backend), nonces)
                .await
                .map_err(|err| format!("probe filesystem store {location}: {err}"))
        }
        StoreUrl::S3 { bucket, prefix } => {
            let region = std::env::var("AWS_REGION")
                .or_else(|_| std::env::var("AWS_DEFAULT_REGION"))
                .unwrap_or_else(|_| "us-east-1".to_owned());
            let endpoint_url = std::env::var("AWS_ENDPOINT_URL").ok();
            let force_path_style = endpoint_url.is_some();
            let s3_store = S3Store::from_config(S3Config {
                bucket,
                prefix,
                region,
                endpoint_url,
                force_path_style,
                credentials: None,
            })
            .await;
            let backend: Arc<dyn ObjectStore> = Arc::new(s3_store);
            TypedStore::open(DynStore(backend), nonces)
                .await
                .map_err(|err| format!("probe S3 store {location}: {err}"))
        }
        StoreUrl::Gs { .. } => Err(format!(
            "gs:// home tier requires S3 interoperability endpoint ({location})"
        )),
        StoreUrl::Gateway(_) => Err(format!(
            "terraned home tier cannot be another gateway URL ({location})"
        )),
    }
}

async fn serve_auto(
    listener: TcpListener,
    app: Router,
    tls: Option<TlsAcceptor>,
) -> Result<(), String> {
    loop {
        let (stream, _peer) = listener
            .accept()
            .await
            .map_err(|err| format!("accept failed: {err}"))?;
        let app_clone = app.clone();
        let tls_clone = tls.clone();
        tokio::spawn(async move {
            let svc = TowerToHyperService::new(app_clone);
            let builder = AutoHttpBuilder::new(TokioExecutor::new());
            if let Some(acceptor) = tls_clone {
                if let Ok(tls_stream) = acceptor.accept(stream).await {
                    let io = TokioIo::new(tls_stream);
                    let _ = builder.serve_connection(io, svc).await;
                }
            } else {
                let io = TokioIo::new(stream);
                let _ = builder.serve_connection(io, svc).await;
            }
        });
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let config_path = match parse_config_path(&args) {
        Ok(Some(path)) => path,
        Ok(None) => return ExitCode::SUCCESS,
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

    let store = match open_home_store(home_location, nonces.as_ref()).await {
        Ok(store) => store,
        Err(err) => {
            eprintln!("terraned: {err}");
            return ExitCode::from(6);
        }
    };

    let store_uuid = match nonces.next_nonce() {
        Ok(uuid) => uuid,
        Err(err) => {
            eprintln!("terraned: failed to generate store UUID: {err}");
            return ExitCode::from(6);
        }
    };
    let store_record = StoreRecord { uuid: store_uuid };
    let store_info = match store_record.encode() {
        Ok(bytes) => bytes,
        Err(err) => {
            eprintln!("terraned: failed to encode store record: {err}");
            return ExitCode::from(6);
        }
    };

    let gw_config = TerranedConfig::from_daemon_config(&cfg, store_info);
    let service = match TerranedService::open(gw_config, store, clock, nonces).await {
        Ok(svc) => svc,
        Err(err) => {
            eprintln!("terraned: failed to hydrate store: {err}");
            return ExitCode::from(6);
        }
    };
    let app = build_router(service);

    let listener = match TcpListener::bind(&address).await {
        Ok(l) => l,
        Err(err) => {
            eprintln!("terraned: failed to bind {address}: {err}");
            return ExitCode::from(6);
        }
    };

    if let Err(err) = serve_auto(listener, app, tls).await {
        eprintln!("terraned: server error: {err}");
        return ExitCode::from(6);
    }

    ExitCode::SUCCESS
}
