//! Clap command-line definitions for the `aos-hub` binary.

use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand};

use crate::{indexing, mirror_live_install, snapshot_input};

#[derive(Parser)]
#[command(name = "aos-hub", version, about = "AOS registry hub server")]
pub(crate) struct Cli {
    /// Hub state directory; holds hub.db when using local SQLite.
    #[arg(long, global = true, env = "HUB_ROOT")]
    pub(crate) root: Option<PathBuf>,

    /// Native database URL; defaults to the SQLite file under --root.
    #[arg(long, global = true, env = "HUB_DATABASE_URL", hide_env_values = true)]
    pub(crate) database_url: Option<String>,

    /// Owner-private file containing the native database URL.
    #[arg(long, global = true, env = "HUB_DATABASE_URL_FILE")]
    pub(crate) database_url_file: Option<PathBuf>,

    /// Database target. The hard-cutover CLI admits only the native `local`
    /// database; Worker administration uses the typed Hub API.
    #[arg(long, global = true, default_value = "local")]
    pub(crate) target: String,
    #[command(subcommand)]
    pub(crate) command: Command,
}

#[derive(Subcommand)]
pub(crate) enum Command {
    /// Capture or verify an offline SQLite database archive.
    Snapshot(snapshot_input::SnapshotArgs),
    /// Reconcile reviewed physical authority metadata with the paired Worker.
    AuthorityControlSync {
        /// Permanent authority identity already approved through the root API.
        #[arg(long)]
        authority_id: String,
        /// Actual configured Worker guard namespace identity.
        #[arg(long, env = "HUB_EXTERNAL_GUARD_NAMESPACE_ID")]
        guard_namespace_id: String,
        /// Actual configured Worker storage executor identity.
        #[arg(long, env = "HUB_EXTERNAL_STORAGE_EXECUTOR_ID")]
        executor_identity: String,
        /// HTTPS origin of the paired Worker.
        #[arg(long, env = "HUB_HYBRID_WORKER_URL")]
        worker_url: String,
        /// Immutable paired deployment identity.
        #[arg(long, env = "HUB_DEPLOYMENT_ID")]
        deployment_id: String,
        /// Owner-private file containing the existing storage control HMAC key.
        #[arg(long, env = "HUB_STORAGE_WORK_KEY_FILE")]
        storage_work_key_file: PathBuf,
        /// Optional base URL of the dedicated Native or Worker authority issuer.
        #[arg(
            long,
            env = "HUB_AUTHORITY_ISSUER_URL",
            requires_all = [
                "issuer_installation_file",
                "issuer_publisher_key_file",
                "issuer_key_id",
                "issuer_public_key_file",
            ]
        )]
        issuer_url: Option<String>,
        /// JSON file containing the immutable `IssuerInstallation` for the live issuer.
        #[arg(
            long,
            env = "HUB_AUTHORITY_ISSUER_INSTALLATION_FILE",
            requires = "issuer_url"
        )]
        issuer_installation_file: Option<PathBuf>,
        /// Owner-private file containing the publisher HMAC key for the live issuer.
        #[arg(
            long,
            env = "HUB_AUTHORITY_PUBLISHER_KEY_FILE",
            requires = "issuer_url"
        )]
        issuer_publisher_key_file: Option<PathBuf>,
        /// Key ID of the live issuer's pinned Ed25519 signing key.
        #[arg(long, env = "HUB_AUTHORITY_ISSUER_KEY_ID", requires = "issuer_url")]
        issuer_key_id: Option<String>,
        /// File containing the live issuer's pinned Ed25519 verifying key hex.
        #[arg(
            long,
            env = "HUB_AUTHORITY_ISSUER_PUBLIC_KEY_FILE",
            requires = "issuer_url"
        )]
        issuer_public_key_file: Option<PathBuf>,
        /// Qualified absolute clock uncertainty in seconds for issuer reply verification.
        #[arg(
            long,
            env = "HUB_AUTHORITY_CLOCK_UNCERTAINTY_SECS",
            default_value_t = 2
        )]
        issuer_clock_uncertainty_secs: i64,
    },
    /// Run the hub server.
    Serve(Box<ServeArgs>),
    /// Re-encrypt sealed database secrets (such as OIDC client secrets) under
    /// the active sealing key.
    ReSeal {
        /// Optional legacy single-key or keyring file used to unseal existing rows.
        #[arg(long)]
        old_key_file: Option<PathBuf>,
        /// Optional target single-key or keyring file used to seal rotated rows
        /// (defaults to AOS_HUB_SECRET_KEY_FILE or <root>/secret.key).
        #[arg(long)]
        new_key_file: Option<PathBuf>,
        /// Re-encrypt rows even if they are already tagged with the active key ID.
        #[arg(long, default_value_t = false)]
        force: bool,
    },
    /// Re-index one registry (or all) now.
    Index(indexing::IndexArgs),
    /// Recover a native deployment by migrating its local database and
    /// optionally bootstrapping the root admin.
    Init {
        /// Bootstrap (create or update) this root admin email, if given.
        #[arg(long, env = "HUB_BOOTSTRAP_ROOT_EMAIL")]
        root_email: Option<String>,
        /// The root admin password. Prefer --root-password-stdin.
        #[arg(long, conflicts_with_all = ["root_password_stdin", "root_password_file"])]
        root_password: Option<String>,
        /// Read the root admin password from stdin (one line).
        #[arg(long, conflicts_with = "root_password_file")]
        root_password_stdin: bool,
        /// Read the root admin password from an owner-private UTF-8 file.
        #[arg(
            long,
            env = "HUB_BOOTSTRAP_ROOT_PASSWORD_FILE",
            requires = "root_email"
        )]
        root_password_file: Option<PathBuf>,
    },
    /// Reset (or create) a root admin's password.
    ///
    /// This recovery command targets the native local database. Ordinary user
    /// administration uses the typed `aos hub` API.
    ResetRoot {
        /// The root admin email.
        #[arg(long)]
        email: String,
        /// The new password. Prefer --password-stdin.
        #[arg(long, conflicts_with_all = ["password_stdin", "password_file"])]
        password: Option<String>,
        /// Read the new password from stdin (one line).
        #[arg(long, conflicts_with = "password_file")]
        password_stdin: bool,
        /// Read the new password from an owner-private UTF-8 file.
        #[arg(long)]
        password_file: Option<PathBuf>,
    },
    /// Inspect the database schema.
    Schema {
        #[command(subcommand)]
        command: SchemaCommand,
    },
    /// Deploy and manage the serverless Worker on a hosting provider.
    Worker {
        #[command(subcommand)]
        command: WorkerCommand,
    },
}

#[derive(Subcommand)]
pub(crate) enum SchemaCommand {
    /// Print the migration statements as a JSON array (for tooling/tests).
    Dump,
}

/// The hosting provider for the serverless Worker deployment.
///
/// Only Cloudflare Workers is implemented today; the abstraction leaves room for
/// future providers (e.g. Fastly Compute) behind the same `worker` commands.
#[derive(Clone, Copy, clap::ValueEnum)]
pub(crate) enum Provider {
    /// Cloudflare Workers (HubDb Durable Object + R2 + KV), via `wrangler`.
    Cloudflare,
}

#[derive(Subcommand)]
pub(crate) enum WorkerCommand {
    /// Render a hybrid Worker profile for a prebuilt shim.mjs artifact.
    RenderHybridConfig(HybridConfigArgs),
    /// Provision selected hybrid resources and update its protected Worker secrets.
    DeployHybrid(HybridDeployArgs),
    /// Install a hybrid Worker with explicit protected Native-matched secrets.
    InstallHybrid(HybridDeployArgs),
    /// Publish independent acceptance for the exact unchanged deployed Worker.
    ActivateHybridDirectUpload(ActivateHybridDirectArgs),
    /// Publish reviewed mirror and optional pack acceptance without redeploying.
    ActivateHybridMirror(ActivateHybridMirrorArgs),
    /// Publish separately reviewed live delivery acceptance without redeploying.
    ActivateHybridMirrorLive(mirror_live_install::Args),
    /// Capture current protected direct upload bindings for independent review.
    InspectHybridDirectUpload(InspectHybridDirectArgs),
    /// Provision provider resources, deploy the Worker, and set its secrets.
    ///
    /// Provider-specific only: `HubDb` applies the closed schema on first use.
    Deploy(WorkerArgs),
    /// Provision the provider resources only (no deploy).
    Provision(WorkerArgs),
    /// Convenience: provision + deploy + set secrets in one shot.
    ///
    /// `HubDb` migrates its own schema on first use; when `--root-email`
    /// is given the root admin is bootstrapped via the seal-gated `HubDb`
    /// endpoint (auto when a `--domain` is bound, else the printed
    /// `worker bootstrap-root` command).
    Install(WorkerArgs),
    /// Create the instance root admin against a deployed Worker's seal-gated
    /// `HubDb` bootstrap endpoint.
    BootstrapRoot(BootstrapRootArgs),
    /// Capture a HubDb SQLite PITR bookmark for the active database instance.
    BackupBookmark(BackupBookmarkArgs),
    /// Schedule a confirmed HubDb SQLite PITR restore on its next session.
    RestoreBookmark(RestoreBookmarkArgs),
    /// Authenticate with the hosting provider (browser OAuth, as an alternative
    /// to a provider API token in the environment).
    Login(ProviderOpt),
    /// Clear the hosting provider's stored credentials.
    Logout(ProviderOpt),
    /// Show the current hosting-provider authentication.
    Whoami(ProviderOpt),
}

#[derive(Args)]
pub(crate) struct HybridConfigArgs {
    /// Cloudflare Worker name.
    #[arg(long)]
    pub(crate) name: String,
    /// R2 bucket attached to the storage executor.
    #[arg(long)]
    pub(crate) bucket: String,
    /// Shared Native and Worker deployment identity.
    #[arg(long)]
    pub(crate) deployment_id: String,
    /// Public HTTPS origin served by the Worker.
    #[arg(long)]
    pub(crate) external_url: String,
    /// Private HTTPS origin of the Native Hub.
    #[arg(long)]
    pub(crate) native_origin_url: String,
    /// Cloudflare custom domain managed by this Worker; repeatable.
    #[arg(long = "domain")]
    pub(crate) domains: Vec<String>,
    /// Include an assets binding for an adjacent assets directory.
    #[arg(long)]
    pub(crate) serve_assets: bool,
    /// Read reviewed secret-free managed R2 direct upload coordinates from JSON.
    #[arg(long)]
    pub(crate) direct_upload_profile_file: Option<PathBuf>,
    /// Read reviewed direct upload transport clock coordinates from JSON.
    #[arg(long)]
    pub(crate) direct_upload_clock_file: Option<PathBuf>,
    /// Read independently signed Worker runtime acceptance from closed JSON.
    #[arg(long)]
    pub(crate) direct_upload_acceptance_file: Option<PathBuf>,
    /// Read the independently trusted Ed25519 reviewer public key as hex text.
    #[arg(long, requires = "direct_upload_kv_source")]
    pub(crate) direct_upload_qualification_public_key_file: Option<PathBuf>,
    /// Select the purpose-specific Cloudflare KV acceptance namespace ID.
    #[arg(
        long,
        group = "direct_upload_kv_source",
        requires = "direct_upload_qualification_public_key_file"
    )]
    pub(crate) direct_upload_acceptance_namespace_id: Option<String>,
    /// Auto-provision the direct-upload acceptance KV namespace during hybrid deploy.
    #[arg(
        long,
        group = "direct_upload_kv_source",
        requires = "direct_upload_qualification_public_key_file"
    )]
    pub(crate) auto_provision_direct_upload_kv: bool,
    /// Read the independently installed mirror reviewer public key as hex text.
    #[arg(long, requires = "mirror_kv_source")]
    pub(crate) mirror_qualification_public_key_file: Option<PathBuf>,
    /// Select the mirror and pack acceptance KV namespace ID.
    #[arg(
        long,
        group = "mirror_kv_source",
        requires = "mirror_qualification_public_key_file"
    )]
    pub(crate) mirror_acceptance_namespace_id: Option<String>,
    /// Auto-provision the mirror acceptance KV namespace during hybrid deploy.
    #[arg(
        long,
        group = "mirror_kv_source",
        requires = "mirror_qualification_public_key_file"
    )]
    pub(crate) auto_provision_mirror_kv: bool,
    /// Select the dedicated bulk verification queue name.
    #[arg(long, requires_all = ["direct_upload_metadata_queue", "direct_upload_maximum_parallel_objects"])]
    pub(crate) direct_upload_bulk_queue: Option<String>,
    /// Select the separate semantic metadata verification queue name.
    #[arg(long, requires_all = ["direct_upload_bulk_queue", "direct_upload_maximum_parallel_objects"])]
    pub(crate) direct_upload_metadata_queue: Option<String>,
    /// Set the bounded queue concurrency ceiling to measure and accept.
    #[arg(long, requires_all = ["direct_upload_bulk_queue", "direct_upload_metadata_queue"])]
    pub(crate) direct_upload_maximum_parallel_objects: Option<u32>,
    /// Set the global bulk queue invocation ceiling independently of isolate pools.
    #[arg(long, requires = "direct_upload_bulk_queue")]
    pub(crate) direct_upload_bulk_maximum_concurrent_invocations: Option<u32>,
    /// Set the global metadata queue invocation ceiling independently of isolate pools.
    #[arg(long, requires = "direct_upload_metadata_queue")]
    pub(crate) direct_upload_metadata_maximum_concurrent_invocations: Option<u32>,
    /// Set bulk batch size; default to the isolate bulk class ceiling.
    #[arg(long, requires = "direct_upload_bulk_queue")]
    pub(crate) direct_upload_bulk_maximum_batch_size: Option<u32>,
    /// Set metadata batch size; default to the isolate aggregate object ceiling.
    #[arg(long, requires = "direct_upload_metadata_queue")]
    pub(crate) direct_upload_metadata_maximum_batch_size: Option<u32>,
    /// Enable the separately authenticated hosted SDK measurement endpoint.
    #[arg(long)]
    pub(crate) direct_upload_conformance: bool,
    /// Enable separately authenticated isolated qualification fixtures.
    #[arg(long, requires_all = ["direct_upload_qualification_maximum_provider_requests", "direct_upload_qualification_maximum_object_bytes"])]
    pub(crate) direct_upload_qualification: bool,
    /// Set the fixed candidate provider request capacity before measurement.
    #[arg(long, requires = "direct_upload_qualification")]
    pub(crate) direct_upload_qualification_maximum_provider_requests: Option<u32>,
    /// Set the fixed candidate object size bound before measurement.
    #[arg(long, requires = "direct_upload_qualification")]
    pub(crate) direct_upload_qualification_maximum_object_bytes: Option<u64>,
    /// Base for three account-unique rate-limit namespace IDs.
    #[arg(long, default_value_t = 1000)]
    pub(crate) rate_limit_namespace_base: u32,
    /// Bare DNS hostnames served through Layer-7 delivery (`HUB_LAYER7_DELIVERY_HOSTS`).
    #[arg(long = "layer7-delivery-host")]
    pub(crate) layer7_delivery_hosts: Vec<String>,
    /// JSON file for `HUB_EXTERNAL_OBJECT_CONSUMER`.
    #[arg(long)]
    pub(crate) external_object_consumer_file: Option<PathBuf>,
    /// JSON file for `HUB_EXTERNAL_DELETE_CONSUMER`.
    #[arg(long)]
    pub(crate) external_delete_consumer_file: Option<PathBuf>,
    /// Guard Durable Object namespace ID (`HUB_EXTERNAL_GUARD_NAMESPACE_ID`).
    #[arg(long)]
    pub(crate) external_guard_namespace_id: Option<String>,
    /// Storage executor identifier (`HUB_EXTERNAL_STORAGE_EXECUTOR_ID`).
    #[arg(long)]
    pub(crate) external_storage_executor_id: Option<String>,
    /// JSON file for `HUB_EXTERNAL_OCI_CONSUMER`.
    #[arg(long)]
    pub(crate) external_oci_consumer_file: Option<PathBuf>,
    /// JSON file for `HUB_EXTERNAL_MIRROR_CONSUMER`.
    #[arg(long)]
    pub(crate) external_mirror_consumer_file: Option<PathBuf>,
    /// Disable Workers Observability (`[observability]` block).
    #[arg(long)]
    pub(crate) no_observability: bool,
    /// Fraction (0.0–1.0) of requests sampled into Workers Logs.
    #[arg(long, default_value_t = 1.0)]
    pub(crate) head_sampling_rate: f64,
    /// Enable Logpush (`logpush = true`).
    #[arg(long)]
    pub(crate) logpush: bool,
}

impl HybridConfigArgs {
    pub(crate) fn to_extras(&self) -> Result<aos_hub_native::cloudflare::HybridDeployExtras> {
        use aos_hub_native::cloudflare;

        let read_optional_json = |path: &Option<PathBuf>, label: &str| -> Result<Option<String>> {
            path.as_ref()
                .map(|p| {
                    std::fs::read_to_string(p)
                        .with_context(|| format!("reading {label} at {}", p.display()))
                })
                .transpose()
        };
        Ok(cloudflare::HybridDeployExtras {
            rate_limit_namespaces: cloudflare::RateLimitNamespaces::from_base(
                self.rate_limit_namespace_base,
            )?,
            layer7_delivery_hosts: self.layer7_delivery_hosts.clone(),
            external_s3: cloudflare::HybridExternalS3Config {
                object_consumer: read_optional_json(
                    &self.external_object_consumer_file,
                    "external object consumer",
                )?,
                delete_consumer: read_optional_json(
                    &self.external_delete_consumer_file,
                    "external delete consumer",
                )?,
                guard_namespace_id: self.external_guard_namespace_id.clone(),
                storage_executor_id: self.external_storage_executor_id.clone(),
                oci_consumer: read_optional_json(
                    &self.external_oci_consumer_file,
                    "external OCI consumer",
                )?,
                mirror_consumer: read_optional_json(
                    &self.external_mirror_consumer_file,
                    "external mirror consumer",
                )?,
            },
            observability: !self.no_observability,
            head_sampling_rate: self.head_sampling_rate,
            logpush: self.logpush,
        })
    }

    pub(crate) fn to_config(&self) -> Result<aos_hub_native::cloudflare::HybridDeployConfig> {
        use aos_hub_native::cloudflare;

        let trust = match (
            &self.direct_upload_qualification_public_key_file,
            &self.direct_upload_acceptance_namespace_id,
        ) {
            (Some(path), Some(namespace)) => Some(
                cloudflare::HybridDirectUploadTrustConfig::from_public_key_file(
                    path,
                    namespace.clone(),
                )?,
            ),
            (Some(path), None) => {
                Some(cloudflare::HybridDirectUploadTrustConfig::from_public_key_file_auto_kv(path)?)
            }
            (None, None) => None,
            (None, Some(_)) => {
                anyhow::bail!("direct reviewer key must be selected with acceptance namespace")
            }
        };
        let mirror_trust = match (
            &self.mirror_qualification_public_key_file,
            &self.mirror_acceptance_namespace_id,
        ) {
            (Some(path), Some(namespace)) => Some(
                cloudflare::HybridMirrorTrustConfig::from_public_key_file(path, namespace.clone())?,
            ),
            (Some(path), None) => {
                Some(cloudflare::HybridMirrorTrustConfig::from_public_key_file_auto_kv(path)?)
            }
            (None, None) => None,
            (None, Some(_)) => {
                anyhow::bail!("mirror reviewer key must be selected with acceptance namespace")
            }
        };
        let queues = match (
            &self.direct_upload_bulk_queue,
            &self.direct_upload_metadata_queue,
            self.direct_upload_maximum_parallel_objects,
        ) {
            (Some(bulk), Some(metadata), Some(maximum_parallel_objects)) => {
                let bulk_invocations = self
                    .direct_upload_bulk_maximum_concurrent_invocations
                    .context(
                        "direct bulk queue requires an independently selected invocation ceiling",
                    )?;
                let metadata_invocations = self.direct_upload_metadata_maximum_concurrent_invocations
                    .context("direct metadata queue requires an independently selected invocation ceiling")?;
                let delivery_policy = |batch: u32, invocations: u32| {
                    aos_hub_db::direct_upload::DirectQueueDeliveryPolicy {
                        maximum_batch_size: aos_hub_db::direct_upload::WireInteger::new(u64::from(
                            batch,
                        )),
                        maximum_concurrent_invocations: Some(
                            aos_hub_db::direct_upload::WireInteger::new(u64::from(invocations)),
                        ),
                    }
                };
                // Default to the whole bounded bulk share; a value that cannot
                // convert is refused by queue validation.
                let bulk_share = aos_hub_db::direct_upload::direct_bulk_class_limit(u64::from(
                    maximum_parallel_objects,
                ));
                let bulk_share = u32::try_from(bulk_share).unwrap_or(0);

                Some(cloudflare::HybridDirectUploadQueueConfig {
                    bulk: bulk.clone(),
                    metadata: metadata.clone(),
                    maximum_parallel_objects,
                    bulk_delivery_policy: delivery_policy(
                        self.direct_upload_bulk_maximum_batch_size
                            .unwrap_or(bulk_share),
                        bulk_invocations,
                    ),
                    metadata_delivery_policy: delivery_policy(
                        self.direct_upload_metadata_maximum_batch_size
                            .unwrap_or(maximum_parallel_objects),
                        metadata_invocations,
                    ),
                })
            }
            (None, None, None) => None,
            _ => anyhow::bail!(
                "direct bulk/metadata queues and measured concurrency must be selected together"
            ),
        };
        let qualification = match (
            self.direct_upload_qualification,
            self.direct_upload_qualification_maximum_provider_requests,
            self.direct_upload_qualification_maximum_object_bytes,
        ) {
            (true, Some(requests), Some(bytes)) => {
                Some(cloudflare::HybridDirectUploadQualificationConfig {
                    maximum_provider_requests: aos_hub_db::direct_upload::WireInteger::new(
                        u64::from(requests),
                    ),
                    maximum_object_bytes: aos_hub_db::direct_upload::WireInteger::new(bytes),
                })
            }
            (false, None, None) => None,
            _ => anyhow::bail!(
                "direct isolated qualification requires explicit opt-in and both candidate bounds"
            ),
        };
        Ok(cloudflare::HybridDeployConfig {
            name: self.name.clone(),
            bucket: self.bucket.clone(),
            deployment_id: self.deployment_id.clone(),
            external_url: self.external_url.clone(),
            native_origin_url: self.native_origin_url.clone(),
            custom_domains: self.domains.clone(),
            serve_assets: self.serve_assets,
            direct_upload: self
                .direct_upload_profile_file
                .as_deref()
                .map(cloudflare::HybridDirectUploadDeployConfig::from_file)
                .transpose()?,
            direct_upload_clock: self
                .direct_upload_clock_file
                .as_deref()
                .map(cloudflare::HybridDirectUploadClockConfig::from_file)
                .transpose()?,
            direct_upload_trust: trust,
            mirror_trust,
            direct_upload_queues: queues,
            direct_upload_acceptance: self
                .direct_upload_acceptance_file
                .as_deref()
                .map(cloudflare::HybridDirectUploadAcceptanceConfig::from_file)
                .transpose()?,
            direct_upload_conformance: self.direct_upload_conformance,
            direct_upload_qualification: qualification,
        })
    }
}

#[derive(Args)]
pub(crate) struct HybridDeployArgs {
    #[command(flatten)]
    pub(crate) config: HybridConfigArgs,
    /// Read the Native-matched ingress key from an owner-private file.
    #[arg(long)]
    pub(crate) hybrid_ingress_key_file: Option<PathBuf>,
    /// Read the Native-matched storage work key from an owner-private file.
    #[arg(long)]
    pub(crate) storage_work_key_file: Option<PathBuf>,
    /// Read the separate Native-matched physical guard key from a private file.
    #[arg(long)]
    pub(crate) direct_upload_guard_key_file: Option<PathBuf>,
    /// Read the separate durable journal authentication key from a private file.
    #[arg(long)]
    pub(crate) direct_upload_journal_key_file: Option<PathBuf>,
    /// Read the persistent scoped S3 access key ID from an owner-private file.
    #[arg(long, requires = "direct_upload_secret_access_key_file")]
    pub(crate) direct_upload_access_key_id_file: Option<PathBuf>,
    /// Read the matching persistent scoped S3 secret key from a private file.
    #[arg(long, requires = "direct_upload_access_key_id_file")]
    pub(crate) direct_upload_secret_access_key_file: Option<PathBuf>,
    /// Read the separate hosted measurement control key from a private file.
    #[arg(long)]
    pub(crate) direct_upload_conformance_key_file: Option<PathBuf>,
}

impl HybridDeployArgs {
    pub(crate) fn secret_files(&self) -> aos_hub_native::cloudflare::HybridDeploySecretFiles {
        aos_hub_native::cloudflare::HybridDeploySecretFiles {
            hybrid_ingress_key_file: self.hybrid_ingress_key_file.clone(),
            storage_work_key_file: self.storage_work_key_file.clone(),
            direct_upload_guard_key_file: self.direct_upload_guard_key_file.clone(),
            direct_upload_journal_key_file: self.direct_upload_journal_key_file.clone(),
            direct_upload_access_key_id_file: self.direct_upload_access_key_id_file.clone(),
            direct_upload_secret_access_key_file: self.direct_upload_secret_access_key_file.clone(),
            direct_upload_conformance_key_file: self.direct_upload_conformance_key_file.clone(),
        }
    }
}

#[derive(Args)]
pub(crate) struct ActivateHybridDirectArgs {
    #[command(flatten)]
    pub(crate) config: HybridConfigArgs,
    /// Authenticate current protected Worker bindings with the existing guard key.
    #[arg(long)]
    pub(crate) direct_upload_guard_key_file: PathBuf,
}

#[derive(Args)]
pub(crate) struct ActivateHybridMirrorArgs {
    #[command(flatten)]
    pub(crate) config: HybridConfigArgs,
    /// Authenticate the unchanged deployment with the existing Native-matched guard role.
    #[arg(long)]
    pub(crate) direct_upload_guard_key_file: PathBuf,
    /// Read independently reviewed and signed hosted mirror evidence from JSON.
    #[arg(long)]
    pub(crate) mirror_acceptance_file: PathBuf,
    /// Read separately signed pack evidence linked to this exact mirror artifact.
    #[arg(long)]
    pub(crate) mirror_pack_acceptance_file: Option<PathBuf>,
}

#[derive(Args)]
pub(crate) struct InspectHybridDirectArgs {
    #[command(flatten)]
    pub(crate) config: HybridConfigArgs,
    /// Authenticate current protected Worker bindings with the existing guard key.
    #[arg(long)]
    pub(crate) direct_upload_guard_key_file: PathBuf,
    /// Read exact independently selected external profiles to inspect from JSON.
    #[arg(long)]
    pub(crate) direct_upload_external_selectors_file: Option<PathBuf>,
}

/// The provider selector for `worker` subcommands that take no other options.
#[derive(Args)]
pub(crate) struct ProviderOpt {
    /// The hosting provider.
    #[arg(long, value_enum, default_value_t = Provider::Cloudflare)]
    pub(crate) provider: Provider,
}

/// Options for `worker bootstrap-root`: a direct seal-authenticated HTTP call to
/// a deployed Worker's `HubDb` root-bootstrap endpoint (no provider auth).
#[derive(Args)]
pub(crate) struct BootstrapRootArgs {
    /// Base URL of the deployed Worker (e.g. `https://hub.example.com` or the
    /// `*.workers.dev` URL).
    #[arg(long)]
    pub(crate) url: String,
    /// The root admin's email.
    #[arg(long)]
    pub(crate) email: String,
    /// The root admin's password (read interactively/stdin if omitted).
    #[arg(long)]
    pub(crate) password: Option<String>,
    /// Read the password from stdin.
    #[arg(long)]
    pub(crate) password_stdin: bool,
    /// The deployment's `HUB_SEAL_KEY` (falls back to the `HUB_SEAL_KEY` env var).
    #[arg(long)]
    pub(crate) seal_key: Option<String>,
}

// Options for a seal-authenticated HubDb recovery bookmark.
#[derive(Args)]
pub(crate) struct BackupBookmarkArgs {
    /// Base URL of the deployed Worker.
    #[arg(long)]
    pub(crate) url: String,
    /// Approximate UTC Unix timestamp in milliseconds; omit for current state.
    #[arg(long)]
    pub(crate) timestamp_ms: Option<u64>,
    /// The deployment's HUB_SEAL_KEY (falls back to the environment).
    #[arg(long)]
    pub(crate) seal_key: Option<String>,
}

// Options for scheduling a destructive HubDb point-in-time restore.
#[derive(Args)]
pub(crate) struct RestoreBookmarkArgs {
    /// Base URL of the deployed Worker.
    #[arg(long)]
    pub(crate) url: String,
    /// Exact Cloudflare PITR bookmark selected from retained evidence.
    #[arg(long)]
    pub(crate) bookmark: String,
    /// Confirm the live HUB_DATABASE_INSTANCE value.
    #[arg(long)]
    pub(crate) confirm_database_instance: String,
    /// Confirm the live deployment identity.
    #[arg(long)]
    pub(crate) confirm_deployment_id: String,
    /// The deployment's HUB_SEAL_KEY (falls back to the environment).
    #[arg(long)]
    pub(crate) seal_key: Option<String>,
}

/// Shared options for the `worker` deployment commands.
#[derive(Args)]
pub(crate) struct WorkerArgs {
    /// The hosting provider.
    #[arg(long, value_enum, default_value_t = Provider::Cloudflare)]
    pub(crate) provider: Provider,
    /// The Worker name. Also the default stem for the provisioned resource names
    /// (R2 bucket, KV namespace, Queue, and Durable Object), so one `--name`
    /// namespaces a whole install — important because those names are unique per
    /// Cloudflare account.
    #[arg(long, default_value = "aos-hub")]
    pub(crate) name: String,
    /// The R2 bucket holding the registry surfaces (default: `<name>-surfaces`).
    /// R2 bucket names are unique per account, so the default is derived from
    /// `--name` rather than a fixed string that would collide across installs.
    #[arg(long)]
    pub(crate) bucket: Option<String>,
    /// The KV namespace title for sessions (default: `<name>-sessions`).
    #[arg(long)]
    pub(crate) kv_title: Option<String>,
    /// The deferred-jobs Queue name (default: `<name>-jobs`).
    #[arg(long)]
    pub(crate) queue: Option<String>,
    /// Base for three account-unique rate-limit namespace IDs.
    #[arg(long, default_value_t = 1000)]
    pub(crate) rate_limit_namespace_base: u32,
    /// Exact HTTPS URL of an optional `aos-hub-egress` router.
    #[arg(long, env = "HUB_EGRESS_GATEWAY_URL", requires = "egress_gateway_key")]
    pub(crate) egress_gateway_url: Option<String>,
    /// Canonical HTTPS control-plane origin (for example `https://aos.example.com`).
    #[arg(long, env = "HUB_EXTERNAL_URL")]
    pub(crate) external_url: Option<String>,
    /// Immutable source/build identity exposed for deployment verification.
    #[arg(long, env = "HUB_DEPLOYMENT_ID")]
    pub(crate) deployment_id: Option<String>,
    /// Enable OCI Distribution discovery and repository pulls.
    #[arg(
        long,
        env = "HUB_OCI_PULL_ENABLED",
        default_value_t = true,
        action = clap::ArgAction::Set,
        num_args = 0..=1,
        default_missing_value = "true",
        require_equals = true
    )]
    pub(crate) oci_pull_enabled: bool,
    /// Enable OCI Distribution discovery and repository pushes.
    #[arg(
        long,
        env = "HUB_OCI_PUSH_ENABLED",
        default_value_t = true,
        action = clap::ArgAction::Set,
        num_args = 0..=1,
        default_missing_value = "true",
        require_equals = true
    )]
    pub(crate) oci_push_enabled: bool,
    /// Enable verified AOS container publication transactions.
    #[arg(
        long,
        env = "HUB_OCI_VERIFIED_PUBLICATION_ENABLED",
        default_value_t = true,
        action = clap::ArgAction::Set,
        num_args = 0..=1,
        default_missing_value = "true",
        require_equals = true
    )]
    pub(crate) oci_verified_publication_enabled: bool,
    /// Enable reviewed container repository, tag, and retention mutations.
    #[arg(
        long,
        env = "HUB_OCI_ADMINISTRATION_ENABLED",
        default_value_t = true,
        action = clap::ArgAction::Set,
        num_args = 0..=1,
        default_missing_value = "true",
        require_equals = true
    )]
    pub(crate) oci_administration_enabled: bool,
    /// Enable reviewed OCI garbage collection.
    #[arg(
        long,
        env = "HUB_OCI_GC_ENABLED",
        default_value_t = true,
        action = clap::ArgAction::Set,
        num_args = 0..=1,
        default_missing_value = "true",
        require_equals = true
    )]
    pub(crate) oci_gc_enabled: bool,
    /// Stable name of the colocated SQLite Durable Object instance.
    ///
    /// Changing this selects a fresh database and is intended for explicit
    /// restore or cutover operations, not routine deployments.
    #[arg(long, default_value = "hub")]
    pub(crate) database_instance: String,
    /// Bind the Worker to a custom domain (e.g. `aos.example.com`): `wrangler
    /// deploy` provisions its DNS record + edge cert, and its zone must be on the
    /// same Cloudflare account. Repeatable — pass `--domain` once per hostname to
    /// bind several typed endpoint domains.
    ///
    /// The domains you pass are the Worker's complete managed custom-domain set:
    /// list every domain the Worker should serve. Omitting `--domain` entirely
    /// emits no route configuration, which leaves any already-bound custom
    /// domains untouched (it does NOT revert the Worker to `*.workers.dev`-only) —
    /// so a routine code redeploy needs no `--domain`. The free
    /// `<name>.<subdomain>.workers.dev` URL is always served regardless.
    ///
    /// The hub takes its canonical public URL (the `{url}/{slug}` push URL, the
    /// OIDC redirect_uri base, the WebAuthn relying-party ID, browse links) from
    /// whatever domain a request arrives on, so you do not configure it
    /// separately — set this and you're done.
    #[arg(long = "domain")]
    pub(crate) domains: Vec<String>,
    /// Bootstrap root admin email (paired with --root-password); install only.
    #[arg(long)]
    pub(crate) root_email: Option<String>,
    /// Bootstrap root admin password. Prefer --root-password-stdin.
    #[arg(long)]
    pub(crate) root_password: Option<String>,
    /// Read the root admin password from stdin (one line).
    #[arg(long)]
    pub(crate) root_password_stdin: bool,
    /// HS256 JWT signing secret; minted randomly when omitted.
    #[arg(long, env = "HUB_JWT_SECRET")]
    pub(crate) jwt_secret: Option<String>,
    /// At-rest AES-GCM sealing key; minted randomly when omitted.
    #[arg(long, env = "HUB_SEAL_KEY")]
    pub(crate) seal_key: Option<String>,
    /// Owner-private atomic release evidence configuration uploaded as a secret.
    #[arg(long, env = "HUB_RELEASE_EVIDENCE_CONFIG_FILE")]
    pub(crate) release_evidence_config_file: Option<PathBuf>,
    /// `KEY_ID:KEY` already active on the optional egress router.
    #[arg(long, env = "HUB_EGRESS_GATEWAY_KEY", requires = "egress_gateway_url")]
    pub(crate) egress_gateway_key: Option<String>,
    /// Scoped Cloudflare API token used for route-control-plane observation.
    #[arg(long, env = "HUB_CLOUDFLARE_API_TOKEN")]
    pub(crate) cloudflare_api_token: Option<String>,
    /// Magic-link email relay endpoint (HUB_EMAIL_API_URL).
    #[arg(long)]
    pub(crate) email_relay_url: Option<String>,
    /// Bearer token for the email relay (HUB_EMAIL_API_TOKEN).
    #[arg(long)]
    pub(crate) email_api_token: Option<String>,
    /// Shared HMAC key for authenticated delivery assertions from an upstream
    /// TLS, VPN, or layer-7 adapter (HUB_DELIVERY_ATTESTATION_KEY).
    #[arg(long, env = "HUB_DELIVERY_ATTESTATION_KEY")]
    pub(crate) delivery_attestation_key: Option<String>,
    /// Remove any deployed delivery-attestation key and use the standard edge path.
    #[arg(long, conflicts_with = "delivery_attestation_key")]
    pub(crate) disable_delivery_attestation: bool,
    /// JSON file containing Worker TLS-terminator probe signer material.
    #[arg(long)]
    pub(crate) domain_probe_signer_manifest_file: Option<PathBuf>,
    /// Owner-private JSON file uploaded as the Worker's route-reservation keyring.
    #[arg(long, env = "HUB_ROUTE_RESERVATION_KEYS_FILE")]
    pub(crate) route_reservation_keys_file: Option<PathBuf>,
    /// Verified sender address for Cloudflare Email Service (HUB_EMAIL_FROM).
    /// Setting this adds the `EMAIL` [[send_email]] binding so transactional
    /// email is delivered through Email Service. The sender domain must already
    /// be onboarded in the Cloudflare dashboard (Email -> Email Sending) first.
    #[arg(long)]
    pub(crate) email_from: Option<String>,
    /// Disable Workers Observability (persistent Workers Logs + metrics).
    /// Observability is on by default so production errors are queryable.
    #[arg(long)]
    pub(crate) no_observability: bool,
    /// Fraction (0.0–1.0) of requests sampled into Workers Logs. Default 1.0
    /// (log every request); lower it to trade detail for log volume at scale.
    #[arg(long, default_value_t = 1.0)]
    pub(crate) head_sampling_rate: f64,
    /// Enable Logpush: stream the Worker's logs to an account Logpush job.
    #[arg(long)]
    pub(crate) logpush: bool,
    /// Bare DNS hostnames served through Layer-7 delivery (`HUB_LAYER7_DELIVERY_HOSTS`).
    #[arg(long = "layer7-delivery-host")]
    pub(crate) layer7_delivery_hosts: Vec<String>,
    /// JSON manifest mapping secret version refs (`HUB_SECRET_VERSION_MANIFEST`).
    #[arg(long, env = "HUB_SECRET_VERSION_MANIFEST_FILE")]
    pub(crate) secret_version_manifest_file: Option<PathBuf>,
    /// Signed direct-route publication manifest uploaded as `HUB_ROUTE_PUBLICATION_MANIFEST`.
    #[arg(long, env = "HUB_ROUTE_PUBLICATION_MANIFEST_FILE")]
    pub(crate) route_publication_manifest_file: Option<PathBuf>,
    /// Ed25519 public key verifying `HUB_ROUTE_PUBLICATION_MANIFEST` (`HUB_ROUTE_PUBLICATION_PUBLIC_KEY`).
    #[arg(long, env = "HUB_ROUTE_PUBLICATION_PUBLIC_KEY")]
    pub(crate) route_publication_public_key: Option<String>,
    /// JSON document of registry cache public keys (`HUB_REGISTRY_CACHE_PUBLIC_KEYS`).
    #[arg(long, env = "HUB_REGISTRY_CACHE_PUBLIC_KEYS_FILE")]
    pub(crate) registry_cache_public_keys_file: Option<PathBuf>,
    /// Worker request-sharding mode (`on`, `read`, or `off`) emitted as `HUB_REQUEST_SHARDING`.
    #[arg(long, env = "HUB_REQUEST_SHARDING", default_value = "on")]
    pub(crate) request_sharding: String,
    /// DNS-over-HTTPS JSON resolver endpoint emitted as `HUB_DNS_JSON_ENDPOINT`.
    #[arg(
        long,
        env = "HUB_DNS_JSON_ENDPOINT",
        default_value = "https://dns.google/resolve"
    )]
    pub(crate) dns_json_endpoint: String,
    /// Dedicated internal Worker-to-HubDb authentication token (`HUB_INTERNAL_AUTH_TOKEN`).
    #[arg(long, env = "HUB_INTERNAL_AUTH_TOKEN")]
    pub(crate) internal_auth_token: Option<String>,
}

impl WorkerArgs {
    /// The R2 bucket name, defaulting to `<name>-surfaces` (R2 bucket names are
    /// unique per account, so the default is per-install).
    pub(crate) fn bucket(&self) -> String {
        self.bucket
            .clone()
            .unwrap_or_else(|| format!("{}-surfaces", self.name))
    }

    /// The KV namespace title, defaulting to `<name>-sessions`.
    pub(crate) fn kv_title(&self) -> String {
        self.kv_title
            .clone()
            .unwrap_or_else(|| format!("{}-sessions", self.name))
    }

    /// The deferred-jobs Queue name, defaulting to `<name>-jobs`.
    pub(crate) fn queue(&self) -> String {
        self.queue
            .clone()
            .unwrap_or_else(|| format!("{}-jobs", self.name))
    }
}

/// Arguments for `aos-hub serve`.
#[derive(Args)]
pub(crate) struct ServeArgs {
    /// Listen address (defaults to 0.0.0.0:$PORT when PORT is set, else 127.0.0.1:8420).
    #[arg(long, env = "HUB_LISTEN")]
    pub(crate) listen: Option<String>,
    /// Zero-config development mode: defaults --root to ./.aos-hub.
    #[arg(long)]
    pub(crate) dev: bool,
    /// Seed demo data on startup if the instance looks empty (dev).
    #[arg(long)]
    pub(crate) seed: bool,
    /// Externally reachable base URL for setup snippets.
    #[arg(long, env = "HUB_EXTERNAL_URL")]
    pub(crate) external_url: Option<String>,
    /// Serving topology: local Native or Worker-fronted hybrid.
    #[arg(long, env = "HUB_TOPOLOGY", default_value = "native", value_parser = ["native", "hybrid"])]
    pub(crate) topology: String,
    /// Active HMAC key shared with the hybrid Worker ingress.
    #[arg(long, env = "HUB_HYBRID_INGRESS_KEY_FILE")]
    pub(crate) hybrid_ingress_key_file: Option<PathBuf>,
    /// Previous HMAC key accepted from the hybrid Worker during key rotation.
    #[arg(long, env = "HUB_HYBRID_INGRESS_PREVIOUS_KEY_FILE")]
    pub(crate) hybrid_ingress_previous_key_file: Option<PathBuf>,
    /// HTTPS origin of the hybrid Worker storage executor.
    #[arg(long, env = "HUB_HYBRID_WORKER_URL")]
    pub(crate) hybrid_worker_url: Option<String>,
    /// HTTPS origin hostname presented to the hybrid Worker's origin fetch.
    #[arg(long, env = "HUB_HYBRID_ORIGIN_URL")]
    pub(crate) hybrid_origin_url: Option<String>,
    /// Upload transport: direct (default) or explicit Worker proxy compatibility.
    #[arg(long, env = "HUB_HYBRID_UPLOAD_MODE")]
    pub(crate) hybrid_upload_mode: Option<aos_hub_db::hybrid_upload::HybridUploadMode>,
    /// Active HMAC key used to authorize Native-issued storage plans.
    #[arg(long, env = "HUB_STORAGE_WORK_KEY_FILE")]
    pub(crate) storage_work_key_file: Option<PathBuf>,
    /// Previous storage-work HMAC key tracked during key rotation.
    #[arg(long, env = "HUB_STORAGE_WORK_PREVIOUS_KEY_FILE")]
    pub(crate) storage_work_previous_key_file: Option<PathBuf>,
    /// Owner-private file containing the at-rest AES-GCM sealing key or JSON keyring.
    #[arg(long, env = "AOS_HUB_SECRET_KEY_FILE")]
    pub(crate) secret_key_file: Option<PathBuf>,
    /// Read independently signed direct provider/runtime acceptance entries.
    #[arg(long, env = "HUB_DIRECT_UPLOAD_ACCEPTANCE_FILE")]
    pub(crate) direct_upload_acceptance_file: Option<PathBuf>,
    /// Read the separately trusted direct qualification reviewer public keys.
    #[arg(long, env = "HUB_DIRECT_UPLOAD_REVIEW_KEYS_FILE")]
    pub(crate) direct_upload_review_keys_file: Option<PathBuf>,
    /// Read the independent physical guard challenge and reply key.
    #[arg(long, env = "HUB_DIRECT_UPLOAD_GUARD_KEY_FILE")]
    pub(crate) direct_upload_guard_key_file: Option<PathBuf>,
    /// Read exact current External OCI profile and Worker identity pins.
    #[arg(long, env = "HUB_EXTERNAL_OCI_PINS_FILE")]
    pub(crate) external_oci_pins_file: Option<PathBuf>,
    /// Read independently signed External OCI workflow acceptance artifacts.
    #[arg(long, env = "HUB_EXTERNAL_OCI_ACCEPTANCE_FILE")]
    pub(crate) external_oci_acceptance_file: Option<PathBuf>,
    /// Read separately trusted External OCI reviewer public keys.
    #[arg(long, env = "HUB_EXTERNAL_OCI_REVIEW_KEYS_FILE")]
    pub(crate) external_oci_review_keys_file: Option<PathBuf>,
    /// Read the existing External object guard role key, distinct from storage work.
    #[arg(long, env = "HUB_EXTERNAL_OBJECT_GUARD_KEY_FILE")]
    pub(crate) external_object_guard_key_file: Option<PathBuf>,
    /// Opt in to independently reviewed emulator-only OCI document SDK use.
    #[arg(long, env = "HUB_OCI_SDK_EMULATOR_ACCEPTANCE_FILE")]
    pub(crate) oci_sdk_emulator_acceptance_file: Option<PathBuf>,
    /// Read separately trusted OCI emulator reviewer public keys.
    #[arg(long, env = "HUB_OCI_SDK_EMULATOR_REVIEW_KEYS_FILE")]
    pub(crate) oci_sdk_emulator_review_keys_file: Option<PathBuf>,
    /// Read the existing independent OCI physical guard role key.
    #[arg(long, env = "HUB_OCI_SDK_EMULATOR_GUARD_KEY_FILE")]
    pub(crate) oci_sdk_emulator_guard_key_file: Option<PathBuf>,
    /// PEM certificate chain for native TLS termination.
    #[arg(long, env = "HUB_TLS_CERTIFICATE_FILE")]
    pub(crate) tls_certificate_file: Option<PathBuf>,
    /// PEM private key matching the native TLS certificate.
    #[arg(long, env = "HUB_TLS_PRIVATE_KEY_FILE")]
    pub(crate) tls_private_key_file: Option<PathBuf>,
    /// Immutable deployment identity used by canonical release plans.
    #[arg(long, env = "HUB_DEPLOYMENT_ID")]
    pub(crate) deployment_id: Option<String>,
    /// Stable public key id for environment release receipts.
    #[arg(long, env = "HUB_RELEASE_RECEIPT_KEY_ID")]
    pub(crate) release_receipt_key_id: Option<String>,
    /// Owner-private file containing a standard-base64 Ed25519 signing seed.
    #[arg(long, env = "HUB_RELEASE_RECEIPT_KEY_FILE")]
    pub(crate) release_receipt_key_file: Option<PathBuf>,
    /// Stable public key id for signed channel receipts.
    #[arg(long, env = "HUB_CHANNEL_RECEIPT_KEY_ID")]
    pub(crate) channel_receipt_key_id: Option<String>,
    /// Owner-private file containing the channel Ed25519 signing seed.
    #[arg(long, env = "HUB_CHANNEL_RECEIPT_KEY_FILE")]
    pub(crate) channel_receipt_key_file: Option<PathBuf>,
    /// Owner-private JSON map of trusted Hub receipt key ids to public keys.
    #[arg(long, env = "HUB_RELEASE_PUBLICATION_KEYS_FILE")]
    pub(crate) release_publication_keys_file: Option<PathBuf>,
    /// Owner-private JSON map of qualification key ids to base64 public keys.
    #[arg(long, env = "HUB_QUALIFICATION_KEYS_FILE")]
    pub(crate) qualification_keys_file: Option<PathBuf>,
    /// Seconds between background re-index runs (0 disables).
    #[arg(long, default_value_t = 60)]
    pub(crate) reindex_interval: u64,
    /// File containing the stable HS256 key used to sign access tokens.
    #[arg(long, env = "HUB_JWT_SECRET_FILE")]
    pub(crate) jwt_secret_file: Option<PathBuf>,
    /// Optional previous HS256 key accepted for access-token verification during key rotation.
    #[arg(long, env = "HUB_JWT_PREVIOUS_SECRET_FILE")]
    pub(crate) jwt_previous_secret_file: Option<PathBuf>,
    /// DNS-over-HTTPS JSON resolver endpoint used for domain TXT verification.
    #[arg(long, env = "HUB_DNS_JSON_ENDPOINT")]
    pub(crate) dns_json_endpoint: Option<String>,
    /// File containing the shared HMAC key used by a trusted TLS/VPN/L7
    /// ingress adapter to authenticate delivery assertions.
    #[arg(long, env = "HUB_DELIVERY_ATTESTATION_KEY_FILE")]
    pub(crate) delivery_attestation_key_file: Option<PathBuf>,
    /// JSON file containing native TLS-terminator probe signer material.
    #[arg(long, env = "HUB_DOMAIN_PROBE_SIGNER_MANIFEST_FILE")]
    pub(crate) domain_probe_signer_manifest_file: Option<PathBuf>,
    /// Owner-private signed direct-publication manifest used by route probes.
    #[arg(long, env = "HUB_ROUTE_PUBLICATION_MANIFEST_FILE")]
    pub(crate) route_publication_manifest_file: Option<PathBuf>,
    /// Pinned Ed25519 public key for the signed direct-publication manifest.
    #[arg(long, env = "HUB_ROUTE_PUBLICATION_PUBLIC_KEY")]
    pub(crate) route_publication_public_key: Option<String>,
    /// Owner-private JSON file containing active and retained route URL
    /// reservation HMAC keys.
    #[arg(long, env = "HUB_ROUTE_RESERVATION_KEYS_FILE")]
    pub(crate) route_reservation_keys_file: Option<PathBuf>,
    /// Owner-private JSON map from immutable provider refs to secret files.
    #[arg(long, env = "HUB_SECRET_VERSION_MANIFEST_FILE")]
    pub(crate) secret_version_manifest_file: Option<PathBuf>,
    /// Scoped Cloudflare API token used by authenticated CDN route probes.
    #[arg(long, env = "HUB_CLOUDFLARE_API_TOKEN")]
    pub(crate) cloudflare_api_token: Option<String>,
    /// Enable OCI Distribution discovery and repository pulls.
    #[arg(
        long,
        env = "HUB_OCI_PULL_ENABLED",
        default_value_t = true,
        action = clap::ArgAction::Set,
        num_args = 0..=1,
        default_missing_value = "true",
        require_equals = true
    )]
    pub(crate) oci_pull_enabled: bool,
    /// Enable OCI Distribution discovery and repository pushes.
    #[arg(
        long,
        env = "HUB_OCI_PUSH_ENABLED",
        default_value_t = true,
        action = clap::ArgAction::Set,
        num_args = 0..=1,
        default_missing_value = "true",
        require_equals = true
    )]
    pub(crate) oci_push_enabled: bool,
    /// Enable verified AOS container publication transactions.
    #[arg(
        long,
        env = "HUB_OCI_VERIFIED_PUBLICATION_ENABLED",
        default_value_t = true,
        action = clap::ArgAction::Set,
        num_args = 0..=1,
        default_missing_value = "true",
        require_equals = true
    )]
    pub(crate) oci_verified_publication_enabled: bool,
    /// Enable reviewed container repository, tag, and retention mutations.
    #[arg(
        long,
        env = "HUB_OCI_ADMINISTRATION_ENABLED",
        default_value_t = true,
        action = clap::ArgAction::Set,
        num_args = 0..=1,
        default_missing_value = "true",
        require_equals = true
    )]
    pub(crate) oci_administration_enabled: bool,
    /// Enable reviewed OCI garbage collection.
    #[arg(
        long,
        env = "HUB_OCI_GC_ENABLED",
        default_value_t = true,
        action = clap::ArgAction::Set,
        num_args = 0..=1,
        default_missing_value = "true",
        require_equals = true
    )]
    pub(crate) oci_gc_enabled: bool,
    /// File containing the scoped Cloudflare API token.
    #[arg(
        long,
        env = "HUB_CLOUDFLARE_API_TOKEN_FILE",
        conflicts_with = "cloudflare_api_token"
    )]
    pub(crate) cloudflare_api_token_file: Option<PathBuf>,
    /// Trust `X-Forwarded-For` from a fronting reverse proxy for client IP rate limiting.
    #[arg(long, env = "HUB_TRUSTED_PROXY", default_value_t = false)]
    pub(crate) trusted_proxy: bool,
    /// HTTP email-relay endpoint for transactional emails (magic links, invitations).
    #[arg(long, env = "HUB_EMAIL_API_URL")]
    pub(crate) email_relay_url: Option<String>,
    /// Bearer token for the HTTP email relay.
    #[arg(
        long,
        env = "HUB_EMAIL_API_TOKEN",
        hide_env_values = true,
        conflicts_with = "email_api_token_file"
    )]
    pub(crate) email_api_token: Option<String>,
    /// Owner-private file containing the bearer token for the HTTP email relay.
    #[arg(
        long,
        env = "HUB_EMAIL_API_TOKEN_FILE",
        conflicts_with = "email_api_token"
    )]
    pub(crate) email_api_token_file: Option<PathBuf>,
    /// Sender email address included in HTTP email-relay requests.
    #[arg(long, env = "HUB_EMAIL_FROM")]
    pub(crate) email_from: Option<String>,
}

