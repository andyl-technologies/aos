//! Serverless Worker provisioning, deployment, and hybrid activation subcommands.

use std::path::PathBuf;

use anyhow::{Context, Result};

use crate::cli_args::{Provider, WorkerArgs, WorkerCommand};
use crate::password_input::read_password;

/// Dispatches the `worker` subcommands (provision/deploy/install) for the
/// selected hosting provider.
///
/// # Errors
///
/// Returns an error if the provider is unsupported, asset resolution fails, or
/// any provisioning/deploy/migration step fails.
pub(crate) async fn run_worker_command(_root: &Option<PathBuf>, command: WorkerCommand) -> Result<()> {
    use aos_hub_native::cloudflare;

    if let WorkerCommand::RenderHybridConfig(args) = &command {
        let config = args.to_config()?;
        let extras = args.to_extras()?;
        print!(
            "{}",
            cloudflare::render_hybrid_wrangler_toml_with_extras(&config, &extras)?
        );
        return Ok(());
    }
    if let WorkerCommand::DeployHybrid(args) | WorkerCommand::InstallHybrid(args) = &command {
        let config = args.config.to_config()?;
        let extras = args.config.to_extras()?;
        let mode = if matches!(&command, WorkerCommand::InstallHybrid(_)) {
            cloudflare::DeployMode::Install
        } else {
            cloudflare::DeployMode::Update
        };
        cloudflare::deploy_hybrid_with_extras(
            &cloudflare::Assets::from_env()?,
            &config,
            &extras,
            &args.secret_files(),
            mode,
        )
        .await?;
        println!(
            "hybrid Worker deployed; direct uploads require independent acceptance for its final version"
        );
        return Ok(());
    }
    if let WorkerCommand::ActivateHybridDirectUpload(args) = &command {
        let config = args.config.to_config()?;
        cloudflare::activate_hybrid_direct_upload(
            &cloudflare::Assets::from_env()?,
            &config,
            &args.direct_upload_guard_key_file,
        )
        .await?;
        println!(
            "independently signed acceptance published for the current unchanged Worker version"
        );
        return Ok(());
    }
    if let WorkerCommand::ActivateHybridMirrorLive(args) = &command {
        return args.run().await;
    }
    if let WorkerCommand::ActivateHybridMirror(args) = &command {
        let cfg = args.config.to_config()?;
        let acceptance = cloudflare::HybridMirrorAcceptanceConfig::from_files(
            &args.mirror_acceptance_file,
            args.mirror_pack_acceptance_file.as_deref(),
        )?;
        let assets = cloudflare::Assets::from_env()?;
        cloudflare::activate_hybrid_mirror(
            &assets,
            &cfg,
            &args.direct_upload_guard_key_file,
            &acceptance,
        )
        .await?;
        println!(
            "reviewed mirror purposes published for the unchanged Worker; runtime qualification remains independently required"
        );
        return Ok(());
    }
    if let WorkerCommand::InspectHybridDirectUpload(args) = &command {
        let config = args.config.to_config()?;
        let selectors = args
            .direct_upload_external_selectors_file
            .as_deref()
            .map(cloudflare::read_hybrid_direct_upload_selectors)
            .transpose()?
            .unwrap_or_default();
        let identity = cloudflare::inspect_hybrid_direct_upload(
            &config,
            &args.direct_upload_guard_key_file,
            selectors,
        )
        .await?;
        println!("{}", serde_json::to_string_pretty(&identity)?);
        return Ok(());
    }

    // `bootstrap-root` is a direct seal-authenticated HTTP call to the deployed
    // Worker's `HubDb` endpoint — it needs no provider assets/auth, so handle it
    // before the provider/asset setup.
    if let WorkerCommand::BootstrapRoot(args) = &command {
        let seal = args
            .seal_key
            .clone()
            .or_else(|| std::env::var("HUB_SEAL_KEY").ok())
            .context("no seal key: pass --seal-key or set HUB_SEAL_KEY (the deploy value)")?;
        let plaintext = read_password(args.password.clone(), args.password_stdin, None)?;
        let id =
            cloudflare::bootstrap_root_remote(&args.url, &seal, &args.email, &plaintext).await?;
        println!("root admin '{}' ready (user id {id})", args.email);
        return Ok(());
    }
    if let WorkerCommand::BackupBookmark(args) = &command {
        let seal = args
            .seal_key
            .clone()
            .or_else(|| std::env::var("HUB_SEAL_KEY").ok())
            .context("no seal key: pass --seal-key or set HUB_SEAL_KEY (the deploy value)")?;
        let bookmark =
            cloudflare::recovery_bookmark_remote(&args.url, &seal, args.timestamp_ms).await?;
        println!("{}", serde_json::to_string_pretty(&bookmark)?);
        return Ok(());
    }
    if let WorkerCommand::RestoreBookmark(args) = &command {
        let seal = args
            .seal_key
            .clone()
            .or_else(|| std::env::var("HUB_SEAL_KEY").ok())
            .context("no seal key: pass --seal-key or set HUB_SEAL_KEY (the deploy value)")?;
        let restore = cloudflare::schedule_recovery_restore_remote(
            &args.url,
            &seal,
            &args.bookmark,
            &args.confirm_database_instance,
            &args.confirm_deployment_id,
        )
        .await?;
        println!("{}", serde_json::to_string_pretty(&restore)?);
        return Ok(());
    }

    let provider = match &command {
        WorkerCommand::Deploy(a) | WorkerCommand::Provision(a) | WorkerCommand::Install(a) => {
            a.provider
        }
        WorkerCommand::Login(p) | WorkerCommand::Logout(p) | WorkerCommand::Whoami(p) => p.provider,
        // Handled above with an early return.
        WorkerCommand::BootstrapRoot(_)
        | WorkerCommand::BackupBookmark(_)
        | WorkerCommand::RestoreBookmark(_)
        | WorkerCommand::DeployHybrid(_)
        | WorkerCommand::InstallHybrid(_)
        | WorkerCommand::ActivateHybridDirectUpload(_)
        | WorkerCommand::ActivateHybridMirror(_)
        | WorkerCommand::ActivateHybridMirrorLive(_)
        | WorkerCommand::InspectHybridDirectUpload(_)
        | WorkerCommand::RenderHybridConfig(_) => Provider::Cloudflare,
    };
    // Only Cloudflare is implemented; the match documents the extension point
    // for future providers (each would resolve its own assets + auth).
    match provider {
        Provider::Cloudflare => {}
    }
    let assets = cloudflare::Assets::from_env()?;

    match &command {
        WorkerCommand::Login(_) => cloudflare::login(&assets).await?,
        WorkerCommand::Logout(_) => cloudflare::logout(&assets).await?,
        WorkerCommand::Whoami(_) => cloudflare::whoami(&assets).await?,
        // Handled by the early return at the top of this function.
        WorkerCommand::BootstrapRoot(_)
        | WorkerCommand::BackupBookmark(_)
        | WorkerCommand::RestoreBookmark(_)
        | WorkerCommand::DeployHybrid(_)
        | WorkerCommand::InstallHybrid(_)
        | WorkerCommand::ActivateHybridDirectUpload(_)
        | WorkerCommand::ActivateHybridMirror(_)
        | WorkerCommand::ActivateHybridMirrorLive(_)
        | WorkerCommand::InspectHybridDirectUpload(_)
        | WorkerCommand::RenderHybridConfig(_) => {}
        WorkerCommand::Provision(args) => {
            let cfg = provision_worker(&assets, args).await?;
            println!("provisioned: R2 {}, KV id {}", cfg.bucket, cfg.kv_id);
        }
        WorkerCommand::Deploy(args) => {
            deploy_worker(&assets, args, cloudflare::DeployMode::Update).await?;
        }
        WorkerCommand::Install(args) => {
            // `HubDb` migrates its schema on first use; the root admin is
            // created via the seal-gated bootstrap endpoint.
            let seal = deploy_worker(&assets, args, cloudflare::DeployMode::Install).await?;
            if let Some(email) = &args.root_email {
                let plaintext =
                    read_password(args.root_password.clone(), args.root_password_stdin, None)?;
                let Some(seal) = seal else {
                    anyhow::bail!(
                        "cannot bootstrap root: this deploy preserved an existing \
                         HUB_SEAL_KEY it does not know — pass --seal-key (the value \
                         used at deploy), or run `aos-hub worker bootstrap-root` \
                         against the deployed URL"
                    );
                };
                if let Some(domain) = args.domains.first() {
                    let base = format!("https://{domain}");
                    let id = aos_hub_native::cloudflare::bootstrap_root_remote(
                        &base, &seal, email, &plaintext,
                    )
                    .await?;
                    println!("root admin '{email}' ready (user id {id})");
                } else {
                    println!(
                        "deploy done — create the root admin against the Worker's \
                         *.workers.dev URL:\n  aos-hub worker bootstrap-root \
                         --url https://<name>.<subdomain>.workers.dev --email {email} \
                         --seal-key {seal}"
                    );
                }
            }
            if args.domains.is_empty() {
                println!(
                    "install complete: serving on the Worker's *.workers.dev URL \
                     (any existing custom domains left untouched)"
                );
            } else {
                println!("install complete: bound to {}", args.domains.join(", "));
            }
        }
    }
    Ok(())
}

/// Provisions the provider resources and resolves a [`cloudflare::DeployConfig`].
async fn provision_worker(
    assets: &aos_hub_native::cloudflare::Assets,
    args: &WorkerArgs,
) -> Result<aos_hub_native::cloudflare::DeployConfig> {
    let external_url = args
        .external_url
        .clone()
        .or_else(|| {
            args.domains
                .first()
                .map(|domain| format!("https://{domain}"))
        })
        .context("worker deploy requires --external-url or at least one --domain")?;
    let mut cfg = aos_hub_native::cloudflare::provision(
        assets,
        &args.name,
        &args.bucket(),
        &args.kv_title(),
        &args.queue(),
        args.egress_gateway_url.as_deref(),
        &external_url,
        args.deployment_id.as_deref(),
        &args.database_instance,
        args.email_relay_url.as_deref(),
        &args.domains,
        aos_hub_native::cloudflare::RateLimitNamespaces::from_base(args.rate_limit_namespace_base)?,
    )
    .await?;
    // Apply the observability flags onto the provisioned config (provision()
    // defaults observability on; these let the operator tune or disable it).
    cfg.observability = !args.no_observability;
    cfg.head_sampling_rate = args.head_sampling_rate;
    cfg.logpush = args.logpush;
    cfg.container_rollout = aos_hub_service::container_rollout::ContainerRollout {
        pull: args.oci_pull_enabled,
        push: args.oci_push_enabled,
        verified_publication: args.oci_verified_publication_enabled,
        administration: args.oci_administration_enabled,
        garbage_collection: args.oci_gc_enabled,
    };
    // Email Service binding: emitted only when a verified sender is supplied.
    cfg.email_from = args.email_from.clone();
    cfg.layer7_delivery_hosts = args.layer7_delivery_hosts.clone();
    cfg.secret_version_manifest = args
        .secret_version_manifest_file
        .as_ref()
        .map(|path| {
            std::fs::read_to_string(path)
                .with_context(|| format!("reading secret version manifest at {}", path.display()))
        })
        .transpose()?;
    cfg.route_publication_public_key = args.route_publication_public_key.clone();
    cfg.registry_cache_public_keys = args
        .registry_cache_public_keys_file
        .as_ref()
        .map(|path| {
            std::fs::read_to_string(path).with_context(|| {
                format!("reading registry cache public keys at {}", path.display())
            })
        })
        .transpose()?;
    cfg.request_sharding = args.request_sharding.clone();
    cfg.dns_json_endpoint = args.dns_json_endpoint.clone();
    Ok(cfg)
}

/// Provisions, deploys the bundled Worker wasm, and applies its runtime secrets.
///
/// Does **not** migrate the database — that is the provider-neutral `init` step.
/// Deploys the worker and returns the **effective** `HUB_SEAL_KEY` — the value
/// supplied via `--seal-key`/`HUB_SEAL_KEY`, or the one freshly minted by this
/// deploy — so the caller (`worker install`) can authenticate the seal-gated
/// `HubDb` root-bootstrap call. `None` when the seal was preserved from a prior
/// deploy (so this run does not know it).
async fn deploy_worker(
    assets: &aos_hub_native::cloudflare::Assets,
    args: &WorkerArgs,
    mode: aos_hub_native::cloudflare::DeployMode,
) -> Result<Option<String>> {
    use aos_hub_native::cloudflare;

    let domain_probe_signer_manifest = args
        .domain_probe_signer_manifest_file
        .as_ref()
        .map(|path| {
            aos_hub_native::auth::seal::read_secret_file(path)
                .and_then(|bytes| {
                    String::from_utf8(bytes)
                        .map_err(anyhow::Error::from)
                        .context("domain-probe signer manifest is not UTF-8")
                })
                .with_context(|| {
                    format!("reading domain-probe signer manifest at {}", path.display())
                })
        })
        .transpose()?;
    let route_reservation_keyring = args
        .route_reservation_keys_file
        .as_ref()
        .map(|path| {
            aos_hub_native::auth::seal::read_secret_file(path)
                .and_then(|bytes| {
                    String::from_utf8(bytes)
                        .map_err(anyhow::Error::from)
                        .context("route reservation keyring is not UTF-8")
                })
                .with_context(|| format!("reading route reservation keyring at {}", path.display()))
        })
        .transpose()?;
    let release_evidence_config = args
        .release_evidence_config_file
        .as_ref()
        .map(|path| {
            aos_hub_native::auth::seal::read_secret_file(path)
                .and_then(|bytes| {
                    String::from_utf8(bytes)
                        .map_err(anyhow::Error::from)
                        .context("release evidence configuration is not UTF-8")
                })
                .with_context(|| {
                    format!(
                        "reading release evidence configuration at {}",
                        path.display()
                    )
                })
        })
        .transpose()?;
    let route_publication_manifest = args
        .route_publication_manifest_file
        .as_ref()
        .map(|path| {
            aos_hub_native::auth::seal::read_secret_file(path)
                .and_then(|bytes| {
                    String::from_utf8(bytes)
                        .map_err(anyhow::Error::from)
                        .context("route publication manifest is not UTF-8")
                })
                .with_context(|| {
                    format!("reading route publication manifest at {}", path.display())
                })
        })
        .transpose()?;
    let extra_secrets = cloudflare::WorkerExtraSecrets {
        route_publication_manifest,
        internal_auth_token: args.internal_auth_token.clone(),
    };
    let secrets = cloudflare::Secrets {
        jwt_secret: args.jwt_secret.clone(),
        seal_key: args.seal_key.clone(),
        egress_gateway_key: args.egress_gateway_key.clone(),
        cloudflare_api_token: args.cloudflare_api_token.clone(),
        email_api_token: args.email_api_token.clone(),
        delivery_attestation_key: args.delivery_attestation_key.clone(),
        disable_delivery_attestation: args.disable_delivery_attestation,
        domain_probe_signer_manifest,
        route_reservation_keyring,
        release_evidence_config,
    };
    secrets.validate()?;
    let cfg = provision_worker(assets, args).await?;
    let applied =
        cloudflare::deploy_with_extra_secrets(assets, &cfg, &secrets, &extra_secrets, mode).await?;
    if applied.minted_jwt_secret.is_some() || applied.minted_seal_key.is_some() {
        println!("NOTE: store these freshly minted secrets — they are not recoverable:");
        if let Some(jwt) = &applied.minted_jwt_secret {
            println!("  HUB_JWT_SECRET={jwt}");
        }
        if let Some(seal) = &applied.minted_seal_key {
            println!("  HUB_SEAL_KEY={seal}");
        }
    }
    if args.domains.is_empty() {
        println!(
            "deployed: serving on the Worker's *.workers.dev URL \
             (any existing custom domains left untouched)"
        );
    } else {
        println!("deployed: bound to {}", args.domains.join(", "));
    }
    // The effective seal: supplied wins, else the env value, else a fresh mint.
    Ok(args
        .seal_key
        .clone()
        .or_else(|| std::env::var("HUB_SEAL_KEY").ok())
        .or(applied.minted_seal_key))
}
