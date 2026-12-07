//! The `aos-hub` binary: local-first registry hub server.
//!
//! Local-first operation is a hard requirement: this binary, a
//! SQLite database, and local bindings form a complete hub. Ordinary
//! organization, registry, cache, binding, and delivery administration uses
//! the typed `aos hub` API; this process binary owns serving, indexing,
//! deployment and recovery only. A one-machine serving loop is:
//!
//! ```text
//! # Configure the organization, registry, bindings, and placements with `aos hub`.
//! aos-hub --root ~/hub serve --listen 127.0.0.1:8420
//! # apr release …                                 (publish)
//! # apm: url = "http://127.0.0.1:8420/demo/packages/" (consume)
//! ```
//!
//! `serve --dev` boots zero-config with a root under the current
//! directory and a periodic background re-index.

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use aos_hub_service::service::RouteReservationKeyring as _;
use clap::{Args, Parser, Subcommand};

use aos_hub_native::db::Database;
use aos_hub_native::server::{router, AppState};

mod database_input;
mod indexing;
mod logging;
mod mirror_live_install;
mod password_input;
mod serve_helpers;
mod signing_input;
mod snapshot_input;

use password_input::read_password;

#[derive(Parser)]
#[command(name = "aos-hub", version, about = "AOS registry hub server")]
struct Cli {
    /// Hub state directory; holds hub.db when using local SQLite.
    #[arg(long, global = true, env = "HUB_ROOT")]
    root: Option<PathBuf>,

    /// Native database URL; defaults to the SQLite file under --root.
    #[arg(long, global = true, env = "HUB_DATABASE_URL", hide_env_values = true)]
    database_url: Option<String>,

    /// Owner-private file containing the native database URL.
    #[arg(long, global = true, env = "HUB_DATABASE_URL_FILE")]
    database_url_file: Option<PathBuf>,

    /// Database target. The hard-cutover CLI admits only the native `local`
    /// database; Worker administration uses the typed Hub API.
    #[arg(long, global = true, default_value = "local")]
    target: String,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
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
    },
    /// Run the hub server.
    Serve {
        /// Listen address.
        #[arg(long, env = "HUB_LISTEN", default_value = "127.0.0.1:8420")]
        listen: String,
        /// Zero-config development mode: defaults --root to ./.aos-hub.
        #[arg(long)]
        dev: bool,
        /// Seed demo data on startup if the instance looks empty (dev).
        #[arg(long)]
        seed: bool,
        /// Externally reachable base URL for setup snippets.
        #[arg(long, env = "HUB_EXTERNAL_URL")]
        external_url: Option<String>,
        /// Serving topology: local Native or Worker-fronted hybrid.
        #[arg(long, env = "HUB_TOPOLOGY", default_value = "native", value_parser = ["native", "hybrid"])]
        topology: String,
        /// HMAC key shared with the hybrid Worker ingress.
        #[arg(long, env = "HUB_HYBRID_INGRESS_KEY_FILE")]
        hybrid_ingress_key_file: Option<PathBuf>,
        /// HTTPS origin of the hybrid Worker storage executor.
        #[arg(long, env = "HUB_HYBRID_WORKER_URL")]
        hybrid_worker_url: Option<String>,
        /// HTTPS origin hostname presented to the hybrid Worker's origin fetch.
        #[arg(long, env = "HUB_HYBRID_ORIGIN_URL")]
        hybrid_origin_url: Option<String>,
        /// Upload transport: direct (default) or explicit Worker proxy compatibility.
        #[arg(long, env = "HUB_HYBRID_UPLOAD_MODE")]
        hybrid_upload_mode: Option<aos_hub_db::hybrid_upload::HybridUploadMode>,
        /// HMAC key used to authorize Native-issued storage plans.
        #[arg(long, env = "HUB_STORAGE_WORK_KEY_FILE")]
        storage_work_key_file: Option<PathBuf>,
        /// Read independently signed direct provider/runtime acceptance entries.
        #[arg(long, env = "HUB_DIRECT_UPLOAD_ACCEPTANCE_FILE")]
        direct_upload_acceptance_file: Option<PathBuf>,
        /// Read the separately trusted direct qualification reviewer public keys.
        #[arg(long, env = "HUB_DIRECT_UPLOAD_REVIEW_KEYS_FILE")]
        direct_upload_review_keys_file: Option<PathBuf>,
        /// Read the independent physical guard challenge and reply key.
        #[arg(long, env = "HUB_DIRECT_UPLOAD_GUARD_KEY_FILE")]
        direct_upload_guard_key_file: Option<PathBuf>,
        /// Read exact current External OCI profile and Worker identity pins.
        #[arg(long, env = "HUB_EXTERNAL_OCI_PINS_FILE")]
        external_oci_pins_file: Option<PathBuf>,
        /// Read independently signed External OCI workflow acceptance artifacts.
        #[arg(long, env = "HUB_EXTERNAL_OCI_ACCEPTANCE_FILE")]
        external_oci_acceptance_file: Option<PathBuf>,
        /// Read separately trusted External OCI reviewer public keys.
        #[arg(long, env = "HUB_EXTERNAL_OCI_REVIEW_KEYS_FILE")]
        external_oci_review_keys_file: Option<PathBuf>,
        /// Read the existing External object guard role key, distinct from storage work.
        #[arg(long, env = "HUB_EXTERNAL_OBJECT_GUARD_KEY_FILE")]
        external_object_guard_key_file: Option<PathBuf>,
        /// Opt in to independently reviewed emulator-only OCI document SDK use.
        #[arg(long, env = "HUB_OCI_SDK_EMULATOR_ACCEPTANCE_FILE")]
        oci_sdk_emulator_acceptance_file: Option<PathBuf>,
        /// Read separately trusted OCI emulator reviewer public keys.
        #[arg(long, env = "HUB_OCI_SDK_EMULATOR_REVIEW_KEYS_FILE")]
        oci_sdk_emulator_review_keys_file: Option<PathBuf>,
        /// Read the existing independent OCI physical guard role key.
        #[arg(long, env = "HUB_OCI_SDK_EMULATOR_GUARD_KEY_FILE")]
        oci_sdk_emulator_guard_key_file: Option<PathBuf>,
        /// PEM certificate chain for native TLS termination.
        #[arg(long, env = "HUB_TLS_CERTIFICATE_FILE")]
        tls_certificate_file: Option<PathBuf>,
        /// PEM private key matching the native TLS certificate.
        #[arg(long, env = "HUB_TLS_PRIVATE_KEY_FILE")]
        tls_private_key_file: Option<PathBuf>,
        /// Immutable deployment identity used by canonical release plans.
        #[arg(long, env = "HUB_DEPLOYMENT_ID")]
        deployment_id: Option<String>,
        /// Stable public key id for environment release receipts.
        #[arg(long, env = "HUB_RELEASE_RECEIPT_KEY_ID")]
        release_receipt_key_id: Option<String>,
        /// Owner-private file containing a standard-base64 Ed25519 signing seed.
        #[arg(long, env = "HUB_RELEASE_RECEIPT_KEY_FILE")]
        release_receipt_key_file: Option<PathBuf>,
        /// Stable public key id for signed channel receipts.
        #[arg(long, env = "HUB_CHANNEL_RECEIPT_KEY_ID")]
        channel_receipt_key_id: Option<String>,
        /// Owner-private file containing the channel Ed25519 signing seed.
        #[arg(long, env = "HUB_CHANNEL_RECEIPT_KEY_FILE")]
        channel_receipt_key_file: Option<PathBuf>,
        /// Owner-private JSON map of trusted Hub receipt key ids to public keys.
        #[arg(long, env = "HUB_RELEASE_PUBLICATION_KEYS_FILE")]
        release_publication_keys_file: Option<PathBuf>,
        /// Owner-private JSON map of qualification key ids to base64 public keys.
        #[arg(long, env = "HUB_QUALIFICATION_KEYS_FILE")]
        qualification_keys_file: Option<PathBuf>,
        /// Seconds between background re-index runs (0 disables).
        #[arg(long, default_value_t = 60)]
        reindex_interval: u64,
        /// File containing the stable HS256 key used to sign access tokens.
        #[arg(long, env = "HUB_JWT_SECRET_FILE")]
        jwt_secret_file: Option<PathBuf>,
        /// File containing the shared HMAC key used by a trusted TLS/VPN/L7
        /// ingress adapter to authenticate delivery assertions.
        #[arg(long, env = "HUB_DELIVERY_ATTESTATION_KEY_FILE")]
        delivery_attestation_key_file: Option<PathBuf>,
        /// JSON file containing native TLS-terminator probe signer material.
        #[arg(long, env = "HUB_DOMAIN_PROBE_SIGNER_MANIFEST_FILE")]
        domain_probe_signer_manifest_file: Option<PathBuf>,
        /// Owner-private signed direct-publication manifest used by route probes.
        #[arg(long, env = "HUB_ROUTE_PUBLICATION_MANIFEST_FILE")]
        route_publication_manifest_file: Option<PathBuf>,
        /// Pinned Ed25519 public key for the signed direct-publication manifest.
        #[arg(long, env = "HUB_ROUTE_PUBLICATION_PUBLIC_KEY")]
        route_publication_public_key: Option<String>,
        /// Owner-private JSON file containing active and retained route URL
        /// reservation HMAC keys.
        #[arg(long, env = "HUB_ROUTE_RESERVATION_KEYS_FILE")]
        route_reservation_keys_file: Option<PathBuf>,
        /// Owner-private JSON map from immutable provider refs to secret files.
        #[arg(long, env = "HUB_SECRET_VERSION_MANIFEST_FILE")]
        secret_version_manifest_file: Option<PathBuf>,
        /// Scoped Cloudflare API token used by authenticated CDN route probes.
        #[arg(long, env = "HUB_CLOUDFLARE_API_TOKEN")]
        cloudflare_api_token: Option<String>,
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
        oci_pull_enabled: bool,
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
        oci_push_enabled: bool,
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
        oci_verified_publication_enabled: bool,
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
        oci_administration_enabled: bool,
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
        oci_gc_enabled: bool,
        /// File containing the scoped Cloudflare API token.
        #[arg(
            long,
            env = "HUB_CLOUDFLARE_API_TOKEN_FILE",
            conflicts_with = "cloudflare_api_token"
        )]
        cloudflare_api_token_file: Option<PathBuf>,
        /// Trust `X-Forwarded-For` from a fronting reverse proxy for client IP rate limiting.
        #[arg(long, env = "HUB_TRUSTED_PROXY", default_value_t = false)]
        trusted_proxy: bool,
        /// HTTP email-relay endpoint for transactional emails (magic links, invitations).
        #[arg(long, env = "HUB_EMAIL_API_URL")]
        email_relay_url: Option<String>,
        /// Bearer token for the HTTP email relay.
        #[arg(
            long,
            env = "HUB_EMAIL_API_TOKEN",
            hide_env_values = true,
            conflicts_with = "email_api_token_file"
        )]
        email_api_token: Option<String>,
        /// Owner-private file containing the bearer token for the HTTP email relay.
        #[arg(
            long,
            env = "HUB_EMAIL_API_TOKEN_FILE",
            conflicts_with = "email_api_token"
        )]
        email_api_token_file: Option<PathBuf>,
        /// Sender email address included in HTTP email-relay requests.
        #[arg(long, env = "HUB_EMAIL_FROM")]
        email_from: Option<String>,
    },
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
enum SchemaCommand {
    /// Print the migration statements as a JSON array (for tooling/tests).
    Dump,
}

/// The hosting provider for the serverless Worker deployment.
///
/// Only Cloudflare Workers is implemented today; the abstraction leaves room for
/// future providers (e.g. Fastly Compute) behind the same `worker` commands.
#[derive(Clone, Copy, clap::ValueEnum)]
enum Provider {
    /// Cloudflare Workers (HubDb Durable Object + R2 + KV), via `wrangler`.
    Cloudflare,
}

#[derive(Subcommand)]
enum WorkerCommand {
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
struct HybridConfigArgs {
    /// Cloudflare Worker name.
    #[arg(long)]
    name: String,
    /// R2 bucket attached to the storage executor.
    #[arg(long)]
    bucket: String,
    /// Shared Native and Worker deployment identity.
    #[arg(long)]
    deployment_id: String,
    /// Public HTTPS origin served by the Worker.
    #[arg(long)]
    external_url: String,
    /// Private HTTPS origin of the Native Hub.
    #[arg(long)]
    native_origin_url: String,
    /// Cloudflare custom domain managed by this Worker; repeatable.
    #[arg(long = "domain")]
    domains: Vec<String>,
    /// Include an assets binding for an adjacent assets directory.
    #[arg(long)]
    serve_assets: bool,
    /// Read reviewed secret-free managed R2 direct upload coordinates from JSON.
    #[arg(long)]
    direct_upload_profile_file: Option<PathBuf>,
    /// Read reviewed direct upload transport clock coordinates from JSON.
    #[arg(long)]
    direct_upload_clock_file: Option<PathBuf>,
    /// Read independently signed Worker runtime acceptance from closed JSON.
    #[arg(long)]
    direct_upload_acceptance_file: Option<PathBuf>,
    /// Read the independently trusted Ed25519 reviewer public key as hex text.
    #[arg(long, requires = "direct_upload_kv_source")]
    direct_upload_qualification_public_key_file: Option<PathBuf>,
    /// Select the purpose-specific Cloudflare KV acceptance namespace ID.
    #[arg(
        long,
        group = "direct_upload_kv_source",
        requires = "direct_upload_qualification_public_key_file"
    )]
    direct_upload_acceptance_namespace_id: Option<String>,
    /// Auto-provision the direct-upload acceptance KV namespace during hybrid deploy.
    #[arg(
        long,
        group = "direct_upload_kv_source",
        requires = "direct_upload_qualification_public_key_file"
    )]
    auto_provision_direct_upload_kv: bool,
    /// Read the independently installed mirror reviewer public key as hex text.
    #[arg(long, requires = "mirror_kv_source")]
    mirror_qualification_public_key_file: Option<PathBuf>,
    /// Select the mirror and pack acceptance KV namespace ID.
    #[arg(
        long,
        group = "mirror_kv_source",
        requires = "mirror_qualification_public_key_file"
    )]
    mirror_acceptance_namespace_id: Option<String>,
    /// Auto-provision the mirror acceptance KV namespace during hybrid deploy.
    #[arg(
        long,
        group = "mirror_kv_source",
        requires = "mirror_qualification_public_key_file"
    )]
    auto_provision_mirror_kv: bool,
    /// Select the dedicated bulk verification queue name.
    #[arg(long, requires_all = ["direct_upload_metadata_queue", "direct_upload_maximum_parallel_objects"])]
    direct_upload_bulk_queue: Option<String>,
    /// Select the separate semantic metadata verification queue name.
    #[arg(long, requires_all = ["direct_upload_bulk_queue", "direct_upload_maximum_parallel_objects"])]
    direct_upload_metadata_queue: Option<String>,
    /// Set the bounded queue concurrency ceiling to measure and accept.
    #[arg(long, requires_all = ["direct_upload_bulk_queue", "direct_upload_metadata_queue"])]
    direct_upload_maximum_parallel_objects: Option<u32>,
    /// Set the global bulk queue invocation ceiling independently of isolate pools.
    #[arg(long, requires = "direct_upload_bulk_queue")]
    direct_upload_bulk_maximum_concurrent_invocations: Option<u32>,
    /// Set the global metadata queue invocation ceiling independently of isolate pools.
    #[arg(long, requires = "direct_upload_metadata_queue")]
    direct_upload_metadata_maximum_concurrent_invocations: Option<u32>,
    /// Set bulk batch size; default to the isolate bulk class ceiling.
    #[arg(long, requires = "direct_upload_bulk_queue")]
    direct_upload_bulk_maximum_batch_size: Option<u32>,
    /// Set metadata batch size; default to the isolate aggregate object ceiling.
    #[arg(long, requires = "direct_upload_metadata_queue")]
    direct_upload_metadata_maximum_batch_size: Option<u32>,
    /// Enable the separately authenticated hosted SDK measurement endpoint.
    #[arg(long)]
    direct_upload_conformance: bool,
    /// Enable separately authenticated isolated qualification fixtures.
    #[arg(long, requires_all = ["direct_upload_qualification_maximum_provider_requests", "direct_upload_qualification_maximum_object_bytes"])]
    direct_upload_qualification: bool,
    /// Set the fixed candidate provider request capacity before measurement.
    #[arg(long, requires = "direct_upload_qualification")]
    direct_upload_qualification_maximum_provider_requests: Option<u32>,
    /// Set the fixed candidate object size bound before measurement.
    #[arg(long, requires = "direct_upload_qualification")]
    direct_upload_qualification_maximum_object_bytes: Option<u64>,
    /// Base for three account-unique rate-limit namespace IDs.
    #[arg(long, default_value_t = 1000)]
    rate_limit_namespace_base: u32,
    /// Bare DNS hostnames served through Layer-7 delivery (`HUB_LAYER7_DELIVERY_HOSTS`).
    #[arg(long = "layer7-delivery-host")]
    layer7_delivery_hosts: Vec<String>,
    /// JSON file for `HUB_EXTERNAL_OBJECT_CONSUMER`.
    #[arg(long)]
    external_object_consumer_file: Option<PathBuf>,
    /// JSON file for `HUB_EXTERNAL_DELETE_CONSUMER`.
    #[arg(long)]
    external_delete_consumer_file: Option<PathBuf>,
    /// Guard Durable Object namespace ID (`HUB_EXTERNAL_GUARD_NAMESPACE_ID`).
    #[arg(long)]
    external_guard_namespace_id: Option<String>,
    /// Storage executor identifier (`HUB_EXTERNAL_STORAGE_EXECUTOR_ID`).
    #[arg(long)]
    external_storage_executor_id: Option<String>,
    /// JSON file for `HUB_EXTERNAL_OCI_CONSUMER`.
    #[arg(long)]
    external_oci_consumer_file: Option<PathBuf>,
    /// JSON file for `HUB_EXTERNAL_MIRROR_CONSUMER`.
    #[arg(long)]
    external_mirror_consumer_file: Option<PathBuf>,
    /// Disable Workers Observability (`[observability]` block).
    #[arg(long)]
    no_observability: bool,
    /// Fraction (0.0–1.0) of requests sampled into Workers Logs.
    #[arg(long, default_value_t = 1.0)]
    head_sampling_rate: f64,
    /// Enable Logpush (`logpush = true`).
    #[arg(long)]
    logpush: bool,
}

impl HybridConfigArgs {
    fn to_extras(&self) -> Result<aos_hub_native::cloudflare::HybridDeployExtras> {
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

    fn to_config(&self) -> Result<aos_hub_native::cloudflare::HybridDeployConfig> {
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
struct HybridDeployArgs {
    #[command(flatten)]
    config: HybridConfigArgs,
    /// Read the Native-matched ingress key from an owner-private file.
    #[arg(long)]
    hybrid_ingress_key_file: Option<PathBuf>,
    /// Read the Native-matched storage work key from an owner-private file.
    #[arg(long)]
    storage_work_key_file: Option<PathBuf>,
    /// Read the separate Native-matched physical guard key from a private file.
    #[arg(long)]
    direct_upload_guard_key_file: Option<PathBuf>,
    /// Read the separate durable journal authentication key from a private file.
    #[arg(long)]
    direct_upload_journal_key_file: Option<PathBuf>,
    /// Read the persistent scoped S3 access key ID from an owner-private file.
    #[arg(long, requires = "direct_upload_secret_access_key_file")]
    direct_upload_access_key_id_file: Option<PathBuf>,
    /// Read the matching persistent scoped S3 secret key from a private file.
    #[arg(long, requires = "direct_upload_access_key_id_file")]
    direct_upload_secret_access_key_file: Option<PathBuf>,
    /// Read the separate hosted measurement control key from a private file.
    #[arg(long)]
    direct_upload_conformance_key_file: Option<PathBuf>,
}

impl HybridDeployArgs {
    fn secret_files(&self) -> aos_hub_native::cloudflare::HybridDeploySecretFiles {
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
struct ActivateHybridDirectArgs {
    #[command(flatten)]
    config: HybridConfigArgs,
    /// Authenticate current protected Worker bindings with the existing guard key.
    #[arg(long)]
    direct_upload_guard_key_file: PathBuf,
}

#[derive(Args)]
struct ActivateHybridMirrorArgs {
    #[command(flatten)]
    config: HybridConfigArgs,
    /// Authenticate the unchanged deployment with the existing Native-matched guard role.
    #[arg(long)]
    direct_upload_guard_key_file: PathBuf,
    /// Read independently reviewed and signed hosted mirror evidence from JSON.
    #[arg(long)]
    mirror_acceptance_file: PathBuf,
    /// Read separately signed pack evidence linked to this exact mirror artifact.
    #[arg(long)]
    mirror_pack_acceptance_file: Option<PathBuf>,
}

#[derive(Args)]
struct InspectHybridDirectArgs {
    #[command(flatten)]
    config: HybridConfigArgs,
    /// Authenticate current protected Worker bindings with the existing guard key.
    #[arg(long)]
    direct_upload_guard_key_file: PathBuf,
    /// Read exact independently selected external profiles to inspect from JSON.
    #[arg(long)]
    direct_upload_external_selectors_file: Option<PathBuf>,
}

/// The provider selector for `worker` subcommands that take no other options.
#[derive(Args)]
struct ProviderOpt {
    /// The hosting provider.
    #[arg(long, value_enum, default_value_t = Provider::Cloudflare)]
    provider: Provider,
}

/// Options for `worker bootstrap-root`: a direct seal-authenticated HTTP call to
/// a deployed Worker's `HubDb` root-bootstrap endpoint (no provider auth).
#[derive(Args)]
struct BootstrapRootArgs {
    /// Base URL of the deployed Worker (e.g. `https://hub.example.com` or the
    /// `*.workers.dev` URL).
    #[arg(long)]
    url: String,
    /// The root admin's email.
    #[arg(long)]
    email: String,
    /// The root admin's password (read interactively/stdin if omitted).
    #[arg(long)]
    password: Option<String>,
    /// Read the password from stdin.
    #[arg(long)]
    password_stdin: bool,
    /// The deployment's `HUB_SEAL_KEY` (falls back to the `HUB_SEAL_KEY` env var).
    #[arg(long)]
    seal_key: Option<String>,
}

// Options for a seal-authenticated HubDb recovery bookmark.
#[derive(Args)]
struct BackupBookmarkArgs {
    /// Base URL of the deployed Worker.
    #[arg(long)]
    url: String,
    /// Approximate UTC Unix timestamp in milliseconds; omit for current state.
    #[arg(long)]
    timestamp_ms: Option<f64>,
    /// The deployment's HUB_SEAL_KEY (falls back to the environment).
    #[arg(long)]
    seal_key: Option<String>,
}

// Options for scheduling a destructive HubDb point-in-time restore.
#[derive(Args)]
struct RestoreBookmarkArgs {
    /// Base URL of the deployed Worker.
    #[arg(long)]
    url: String,
    /// Exact Cloudflare PITR bookmark selected from retained evidence.
    #[arg(long)]
    bookmark: String,
    /// Confirm the live HUB_DATABASE_INSTANCE value.
    #[arg(long)]
    confirm_database_instance: String,
    /// Confirm the live deployment identity.
    #[arg(long)]
    confirm_deployment_id: String,
    /// The deployment's HUB_SEAL_KEY (falls back to the environment).
    #[arg(long)]
    seal_key: Option<String>,
}

/// Shared options for the `worker` deployment commands.
#[derive(Args)]
struct WorkerArgs {
    /// The hosting provider.
    #[arg(long, value_enum, default_value_t = Provider::Cloudflare)]
    provider: Provider,
    /// The Worker name. Also the default stem for the provisioned resource names
    /// (R2 bucket, KV namespace, Queue, and Durable Object), so one `--name`
    /// namespaces a whole install — important because those names are unique per
    /// Cloudflare account.
    #[arg(long, default_value = "aos-hub")]
    name: String,
    /// The R2 bucket holding the registry surfaces (default: `<name>-surfaces`).
    /// R2 bucket names are unique per account, so the default is derived from
    /// `--name` rather than a fixed string that would collide across installs.
    #[arg(long)]
    bucket: Option<String>,
    /// The KV namespace title for sessions (default: `<name>-sessions`).
    #[arg(long)]
    kv_title: Option<String>,
    /// The deferred-jobs Queue name (default: `<name>-jobs`).
    #[arg(long)]
    queue: Option<String>,
    /// Base for three account-unique rate-limit namespace IDs.
    #[arg(long, default_value_t = 1000)]
    rate_limit_namespace_base: u32,
    /// Exact HTTPS URL of an optional `aos-hub-egress` router.
    #[arg(long, env = "HUB_EGRESS_GATEWAY_URL", requires = "egress_gateway_key")]
    egress_gateway_url: Option<String>,
    /// Canonical HTTPS control-plane origin (for example `https://aos.example.com`).
    #[arg(long, env = "HUB_EXTERNAL_URL")]
    external_url: Option<String>,
    /// Immutable source/build identity exposed for deployment verification.
    #[arg(long, env = "HUB_DEPLOYMENT_ID")]
    deployment_id: Option<String>,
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
    oci_pull_enabled: bool,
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
    oci_push_enabled: bool,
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
    oci_verified_publication_enabled: bool,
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
    oci_administration_enabled: bool,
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
    oci_gc_enabled: bool,
    /// Stable name of the colocated SQLite Durable Object instance.
    ///
    /// Changing this selects a fresh database and is intended for explicit
    /// restore or cutover operations, not routine deployments.
    #[arg(long, default_value = "hub")]
    database_instance: String,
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
    domains: Vec<String>,
    /// Bootstrap root admin email (paired with --root-password); install only.
    #[arg(long)]
    root_email: Option<String>,
    /// Bootstrap root admin password. Prefer --root-password-stdin.
    #[arg(long)]
    root_password: Option<String>,
    /// Read the root admin password from stdin (one line).
    #[arg(long)]
    root_password_stdin: bool,
    /// HS256 JWT signing secret; minted randomly when omitted.
    #[arg(long, env = "HUB_JWT_SECRET")]
    jwt_secret: Option<String>,
    /// At-rest AES-GCM sealing key; minted randomly when omitted.
    #[arg(long, env = "HUB_SEAL_KEY")]
    seal_key: Option<String>,
    /// Owner-private atomic release evidence configuration uploaded as a secret.
    #[arg(long, env = "HUB_RELEASE_EVIDENCE_CONFIG_FILE")]
    release_evidence_config_file: Option<PathBuf>,
    /// `KEY_ID:KEY` already active on the optional egress router.
    #[arg(long, env = "HUB_EGRESS_GATEWAY_KEY", requires = "egress_gateway_url")]
    egress_gateway_key: Option<String>,
    /// Scoped Cloudflare API token used for route-control-plane observation.
    #[arg(long, env = "HUB_CLOUDFLARE_API_TOKEN")]
    cloudflare_api_token: Option<String>,
    /// Magic-link email relay endpoint (HUB_EMAIL_API_URL).
    #[arg(long)]
    email_relay_url: Option<String>,
    /// Bearer token for the email relay (HUB_EMAIL_API_TOKEN).
    #[arg(long)]
    email_api_token: Option<String>,
    /// Shared HMAC key for authenticated delivery assertions from an upstream
    /// TLS, VPN, or layer-7 adapter (HUB_DELIVERY_ATTESTATION_KEY).
    #[arg(long, env = "HUB_DELIVERY_ATTESTATION_KEY")]
    delivery_attestation_key: Option<String>,
    /// Remove any deployed delivery-attestation key and use the standard edge path.
    #[arg(long, conflicts_with = "delivery_attestation_key")]
    disable_delivery_attestation: bool,
    /// JSON file containing Worker TLS-terminator probe signer material.
    #[arg(long)]
    domain_probe_signer_manifest_file: Option<PathBuf>,
    /// Owner-private JSON file uploaded as the Worker's route-reservation keyring.
    #[arg(long, env = "HUB_ROUTE_RESERVATION_KEYS_FILE")]
    route_reservation_keys_file: Option<PathBuf>,
    /// Verified sender address for Cloudflare Email Service (HUB_EMAIL_FROM).
    /// Setting this adds the `EMAIL` [[send_email]] binding so transactional
    /// email is delivered through Email Service. The sender domain must already
    /// be onboarded in the Cloudflare dashboard (Email -> Email Sending) first.
    #[arg(long)]
    email_from: Option<String>,
    /// Disable Workers Observability (persistent Workers Logs + metrics).
    /// Observability is on by default so production errors are queryable.
    #[arg(long)]
    no_observability: bool,
    /// Fraction (0.0–1.0) of requests sampled into Workers Logs. Default 1.0
    /// (log every request); lower it to trade detail for log volume at scale.
    #[arg(long, default_value_t = 1.0)]
    head_sampling_rate: f64,
    /// Enable Logpush: stream the Worker's logs to an account Logpush job.
    #[arg(long)]
    logpush: bool,
    /// Bare DNS hostnames served through Layer-7 delivery (`HUB_LAYER7_DELIVERY_HOSTS`).
    #[arg(long = "layer7-delivery-host")]
    layer7_delivery_hosts: Vec<String>,
    /// JSON manifest mapping secret version refs (`HUB_SECRET_VERSION_MANIFEST`).
    #[arg(long, env = "HUB_SECRET_VERSION_MANIFEST_FILE")]
    secret_version_manifest_file: Option<PathBuf>,
    /// Signed direct-route publication manifest uploaded as `HUB_ROUTE_PUBLICATION_MANIFEST`.
    #[arg(long, env = "HUB_ROUTE_PUBLICATION_MANIFEST_FILE")]
    route_publication_manifest_file: Option<PathBuf>,
    /// Ed25519 public key verifying `HUB_ROUTE_PUBLICATION_MANIFEST` (`HUB_ROUTE_PUBLICATION_PUBLIC_KEY`).
    #[arg(long, env = "HUB_ROUTE_PUBLICATION_PUBLIC_KEY")]
    route_publication_public_key: Option<String>,
    /// JSON document of registry cache public keys (`HUB_REGISTRY_CACHE_PUBLIC_KEYS`).
    #[arg(long, env = "HUB_REGISTRY_CACHE_PUBLIC_KEYS_FILE")]
    registry_cache_public_keys_file: Option<PathBuf>,
    /// Worker request-sharding mode (`on`, `read`, or `off`) emitted as `HUB_REQUEST_SHARDING`.
    #[arg(long, env = "HUB_REQUEST_SHARDING", default_value = "on")]
    request_sharding: String,
    /// DNS-over-HTTPS JSON resolver endpoint emitted as `HUB_DNS_JSON_ENDPOINT`.
    #[arg(
        long,
        env = "HUB_DNS_JSON_ENDPOINT",
        default_value = "https://dns.google/resolve"
    )]
    dns_json_endpoint: String,
    /// Dedicated internal Worker-to-HubDb authentication token (`HUB_INTERNAL_AUTH_TOKEN`).
    #[arg(long, env = "HUB_INTERNAL_AUTH_TOKEN")]
    internal_auth_token: Option<String>,
}

impl WorkerArgs {
    /// The R2 bucket name, defaulting to `<name>-surfaces` (R2 bucket names are
    /// unique per account, so the default is per-install).
    fn bucket(&self) -> String {
        self.bucket
            .clone()
            .unwrap_or_else(|| format!("{}-surfaces", self.name))
    }

    /// The KV namespace title, defaulting to `<name>-sessions`.
    fn kv_title(&self) -> String {
        self.kv_title
            .clone()
            .unwrap_or_else(|| format!("{}-sessions", self.name))
    }

    /// The deferred-jobs Queue name, defaulting to `<name>-jobs`.
    fn queue(&self) -> String {
        self.queue
            .clone()
            .unwrap_or_else(|| format!("{}-jobs", self.name))
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    logging::init();
    let mut cli = Cli::parse();
    if let Command::Snapshot(snapshot) = &cli.command {
        snapshot_input::validate_runtime_inputs(
            cli.root.as_deref(),
            cli.database_url.as_deref(),
            cli.database_url_file.as_deref(),
            &cli.target,
        )?;
        return snapshot_input::run(snapshot).await;
    }
    if let Some(path) = cli.database_url_file.as_ref() {
        anyhow::ensure!(
            cli.database_url.is_none(),
            "configure either HUB_DATABASE_URL or HUB_DATABASE_URL_FILE"
        );
        cli.database_url = Some(database_input::read_database_url_file(path)?);
    }

    match cli.command {
        Command::Snapshot(_) => anyhow::bail!("snapshot dispatch failed"),
        Command::AuthorityControlSync {
            authority_id,
            guard_namespace_id,
            executor_identity,
            worker_url,
            deployment_id,
            storage_work_key_file,
        } => {
            let authority =
                aos_hub_db::storage_authority::PhysicalStorageAuthorityId::parse(&authority_id)?;
            let db = open_db(&cli.root, &cli.target, cli.database_url.as_deref()).await?;
            let key = aos_hub_native::auth::seal::read_secret_file(&storage_work_key_file)?;
            let client = aos_hub_native::storage_work::RemoteStorageWorkClient::new(
                &worker_url,
                deployment_id,
                &key,
            )?;
            let result = client
                .synchronize_storage_authority(
                    &db,
                    &authority,
                    &guard_namespace_id,
                    &executor_identity,
                )
                .await?;
            println!("{}", serde_json::to_string(&result)?);
        }
        Command::Serve {
            listen,
            dev,
            seed,
            external_url,
            topology,
            hybrid_ingress_key_file,
            hybrid_worker_url,
            hybrid_origin_url,
            hybrid_upload_mode,
            storage_work_key_file,
            direct_upload_acceptance_file,
            direct_upload_review_keys_file,
            direct_upload_guard_key_file,
            external_oci_pins_file,
            external_oci_acceptance_file,
            external_oci_review_keys_file,
            external_object_guard_key_file,
            oci_sdk_emulator_acceptance_file,
            oci_sdk_emulator_review_keys_file,
            oci_sdk_emulator_guard_key_file,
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
        } => {
            aos_hub_native::outbound_inventory::initialize()?;
            let root = resolve_root(cli.root, dev)?;
            let supervisor = Arc::new(aos_hub_native::supervisor::TaskSupervisor::new());
            let hybrid = topology == "hybrid";
            let hybrid_origin_host = if hybrid {
                let origin_url = hybrid_origin_url
                    .as_ref()
                    .context("hybrid serving requires HUB_HYBRID_ORIGIN_URL")?;
                let origin =
                    url::Url::parse(origin_url).context("parsing the hybrid Native origin URL")?;
                anyhow::ensure!(
                    origin.scheme() == "https"
                        && origin.path() == "/"
                        && origin.query().is_none()
                        && origin.fragment().is_none()
                        && origin.username().is_empty()
                        && origin.password().is_none(),
                    "hybrid Native origin URL must be an HTTPS origin"
                );
                let configured_external = external_url
                    .as_deref()
                    .context("hybrid serving requires an HTTPS external URL")?;
                let public = url::Url::parse(configured_external)
                    .context("parsing the hybrid public URL")?;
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
                Some(host.to_owned())
            } else {
                None
            };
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
                    cli.database_url.as_deref().is_some_and(|url| {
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
                    std::env::var_os("AOS_HUB_SECRET_KEY_FILE")
                        .is_some_and(|path| !path.is_empty()),
                    "hybrid serving requires a stable AOS_HUB_SECRET_KEY_FILE"
                );
                let deployment_id = deployment_id
                    .as_ref()
                    .context("hybrid serving requires HUB_DEPLOYMENT_ID")?
                    .clone();
                let ingress_key_file = hybrid_ingress_key_file
                    .context("hybrid serving requires HUB_HYBRID_INGRESS_KEY_FILE")?;
                let storage_key_file = storage_work_key_file
                    .context("hybrid serving requires HUB_STORAGE_WORK_KEY_FILE")?;
                let worker_url =
                    hybrid_worker_url.context("hybrid serving requires HUB_HYBRID_WORKER_URL")?;
                let ingress_key = aos_hub_db::hybrid_ingress::HybridIngressKey::new(
                    aos_hub_native::auth::seal::read_secret_file(&ingress_key_file)?,
                )?;
                let storage_key = aos_hub_native::auth::seal::read_secret_file(&storage_key_file)?;
                let mut mirror_profiles = None;
                let mut mirror_guard_key = None;
                match (
                    direct_upload_acceptance_file,
                    direct_upload_review_keys_file,
                    direct_upload_guard_key_file,
                ) {
                    (Some(acceptance_file), Some(review_keys_file), Some(guard_key_file)) => {
                        let acceptances = aos_hub_native::direct_upload::authority::NativeDirectUploadAcceptances::from_files_for_positive_recovery(
                            &acceptance_file, &review_keys_file,
                        )?;
                        mirror_profiles = Some(acceptances.clone());
                        let guard_key = aos_hub_native::auth::seal::read_secret_file(&guard_key_file)?;
                        direct_runtime = Some(Arc::new(aos_hub_native::direct_upload::authority::NativeDirectUploadRuntime::new_for_positive_recovery(
                            &worker_url, &deployment_id, &storage_key, &guard_key, acceptances,
                        )?));
                        mirror_guard_key = Some(guard_key);
                    }
                    (None, None, None) => {}
                    _ => anyhow::bail!(
                        "direct acceptance, review keys and independent guard key files must be configured together"
                    ),
                }
                let work = aos_hub_native::storage_work::RemoteStorageWorkClient::new(
                    &worker_url,
                    deployment_id.clone(),
                    &storage_key,
                )?;
                let work = match mirror_profiles {
                    Some(profiles) => work.with_mirror_profiles(profiles),
                    None => work,
                };
                let work = match mirror_guard_key {
                    Some(key) => work.with_mirror_guard_key(&key)?,
                    None => work,
                };
                let work = match (
                    external_oci_pins_file,
                    external_oci_acceptance_file,
                    external_oci_review_keys_file,
                    external_object_guard_key_file,
                ) {
                    (Some(pins), Some(acceptance), Some(reviewers), Some(guard_file)) => {
                        let guard = aos_hub_native::auth::seal::read_secret_file(&guard_file)?;
                        let runtime = aos_hub_native::storage_work::ExternalOciRuntime::from_files(
                            &pins,
                            &acceptance,
                            &reviewers,
                            &guard,
                        )?;
                        work.with_external_oci_runtime(runtime)?
                    }
                    (None, None, None, None) => work,
                    _ => anyhow::bail!(
                        "External OCI profile, acceptance, reviewer and guard files must be configured together"
                    ),
                };
                let work = match (
                    oci_sdk_emulator_acceptance_file,
                    oci_sdk_emulator_review_keys_file,
                    oci_sdk_emulator_guard_key_file,
                ) {
                    (Some(acceptance), Some(reviewers), Some(guard_file)) => {
                        let accepted =
                            aos_hub_native::oci_sdk_emulation::NativeOciSdkEmulation::from_files(
                                &acceptance,
                                &reviewers,
                                &deployment_id,
                                &worker_url,
                                hybrid_origin_url
                                    .as_deref()
                                    .context("OCI SDK Native origin missing")?,
                            )?;
                        let guard = aos_hub_native::auth::seal::read_secret_file(&guard_file)?;
                        work.with_oci_sdk_emulation(accepted, &guard)?
                    }
                    (None, None, None) => work,
                    _ => anyhow::bail!(
                        "OCI emulator acceptance, reviewer and independent guard key files must be configured together"
                    ),
                };
                serve_helpers::check_console_ready_with_retry(
                    &work,
                    serve_helpers::CONSOLE_READY_MAX_WAIT,
                )
                .await?;
                Some((deployment_id, Arc::new(ingress_key), Arc::new(work)))
            } else {
                anyhow::ensure!(
                    direct_upload_acceptance_file.is_none()
                        && direct_upload_review_keys_file.is_none()
                        && direct_upload_guard_key_file.is_none(),
                    "direct runtime qualification requires hybrid topology"
                );
                anyhow::ensure!(
                    external_oci_pins_file.is_none()
                        && external_oci_acceptance_file.is_none()
                        && external_oci_review_keys_file.is_none()
                        && external_object_guard_key_file.is_none(),
                    "External OCI qualification requires hybrid topology"
                );
                anyhow::ensure!(
                    oci_sdk_emulator_acceptance_file.is_none()
                        && oci_sdk_emulator_review_keys_file.is_none()
                        && oci_sdk_emulator_guard_key_file.is_none(),
                    "OCI emulator SDK opt-in requires Hybrid topology"
                );
                None
            };
            let db = Arc::new(match cli.database_url.as_deref() {
                Some(database_url) => Database::connect(database_url).await?,
                None => Database::open(&root.join("hub.db")).await?,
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
                if !cli.database_url.as_deref().is_some_and(|database_url| {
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
                let snapshots = aos_hub_native::image_snapshot::ImageSnapshotStore::open(&root)?;
                snapshots.load_tracked(&db).await?;
                Some(snapshots)
            };
            let route_reservation_keys_path = match route_reservation_keys_file {
                Some(path) => path,
                None if dev => serve_helpers::ensure_dev_route_reservation_keys(&root)?,
                None => anyhow::bail!(
                    "HUB_ROUTE_RESERVATION_KEYS_FILE is required for route management"
                ),
            };
            let route_reservation_keys = String::from_utf8(
                aos_hub_native::auth::seal::read_secret_file(&route_reservation_keys_path)
                    .with_context(|| {
                        format!(
                            "reading route reservation keyring at {}",
                            route_reservation_keys_path.display()
                        )
                    })?,
            )
            .context("route reservation keyring is not UTF-8")?;
            let route_reservation_keyring = Arc::new(
                aos_hub_service::service::ConfiguredRouteReservationKeyring::from_json(
                    &route_reservation_keys,
                )
                .context("invalid native route reservation keyring")?,
            );
            route_reservation_keyring
                .validate_referenced_versions(&db)
                .await
                .context("route reservation keyring cannot open this database")?;
            let seed_reservation_keys = route_reservation_keyring.snapshot()?;

            // Bind the listening socket only after DB migration, Worker
            // readiness, and keyring validation succeed so load balancers
            // never observe an open port before the service is ready.
            let listener = tokio::net::TcpListener::bind(&listen)
                .await
                .with_context(|| format!("binding {listen}"))?;
            let listen_addr = listener
                .local_addr()
                .context("reading bound listen address")?;
            let external_url = external_url.unwrap_or_else(|| format!("http://{listen_addr}"));
            let tls = match (tls_certificate_file, tls_private_key_file) {
                (Some(certificate), Some(private_key)) => {
                    let public_url = url::Url::parse(&external_url)
                        .context("parsing the native TLS external URL")?;
                    anyhow::ensure!(
                        public_url.scheme() == "https",
                        "native TLS requires an https external URL"
                    );
                    let server_name = match hybrid_origin_host.as_deref() {
                        Some(host) => host,
                        None => public_url
                            .host_str()
                            .context("native TLS external URL has no hostname")?,
                    };
                    anyhow::ensure!(
                        server_name.parse::<std::net::IpAddr>().is_err(),
                        "native TLS external URL must use a DNS hostname for SNI"
                    );
                    Some((certificate, private_key, server_name.to_owned()))
                }
                (None, None) => None,
                _ => anyhow::bail!(
                    "HUB_TLS_CERTIFICATE_FILE and HUB_TLS_PRIVATE_KEY_FILE must be configured together"
                ),
            };
            // Optional one-shot demo seed: populate an empty instance so the
            // server comes up with something to browse. seed_dev is idempotent
            // (it no-ops when the demo org already exists), so leaving --seed on
            // across restarts is safe.
            if seed {
                match aos_hub_native::seed::seed_dev_with_snapshots(
                    &db,
                    &root,
                    Arc::clone(
                        image_snapshots
                            .as_ref()
                            .context("demo seed requires image snapshots")?,
                    ),
                    &aos_hub_native::seed::SeedRouteConfig {
                        listen_addr,
                        external_url: &external_url,
                        reservation_keys: &seed_reservation_keys,
                    },
                )
                .await
                {
                    Ok(aos_hub_native::seed::SeedOutcome::Seeded(report)) => report.print(),
                    Ok(aos_hub_native::seed::SeedOutcome::AlreadySeeded) => {
                        tracing::info!("seed skipped: demo data already present");
                    }
                    Err(err) => {
                        tracing::warn!(error = %format!("{err:#}"), "dev seed failed");
                    }
                }
            }
            let mut app_state = AppState::new(db, external_url).await;
            app_state.trusted_proxy = trusted_proxy;
            if hybrid {
                let pool_db = Arc::clone(&app_state.db);
                supervisor.spawn_periodic(
                    "hybrid-sql-pool-stats",
                    std::time::Duration::from_secs(5),
                    true,
                    move || {
                        let pool_db = Arc::clone(&pool_db);
                        async move {
                            if let Some(stats) = pool_db.pool_stats() {
                                tracing::info!(
                                    open = stats.open,
                                    idle = stats.idle,
                                    maximum = stats.maximum,
                                    "hybrid SQL pool"
                                );
                            }
                        }
                    },
                );
            }
            if cli.database_url.as_deref().is_some_and(|database_url| {
                database_url.starts_with("postgres://") || database_url.starts_with("postgresql://")
            }) {
                app_state.leases = Arc::new(aos_hub_service::lease::DatabasePublishLease::new(
                    Arc::clone(&app_state.db),
                ));
            }
            app_state.container_rollout = aos_hub_service::container_rollout::ContainerRollout {
                pull: oci_pull_enabled,
                push: oci_push_enabled,
                verified_publication: oci_verified_publication_enabled,
                administration: oci_administration_enabled,
                garbage_collection: oci_gc_enabled,
            };
            app_state.deployment_id = deployment_id.clone();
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
                    deployment_id,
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
                        let channel_seed =
                            signing_input::read_signing_seed_file(&channel_seed_path)
                                .with_context(|| {
                                    format!(
                                        "reading channel receipt key at {}",
                                        channel_seed_path.display()
                                    )
                                })?;
                        let publication_keys_source =
                            std::fs::read_to_string(&publication_keys_path).with_context(|| {
                                format!(
                                    "reading publication keys at {}",
                                    publication_keys_path.display()
                                )
                            })?;
                        let publication_keys = serde_json::from_str(&publication_keys_source)
                            .context("parsing publication public-key map")?;
                        let qualification_keys_source =
                            std::fs::read_to_string(&qualification_keys_path).with_context(
                                || {
                                    format!(
                                        "reading qualification keys at {}",
                                        qualification_keys_path.display()
                                    )
                                },
                            )?;
                        let qualification_keys = serde_json::from_str(&qualification_keys_source)
                            .context("parsing qualification public-key map")?;
                        app_state.release_evidence = Some(Arc::new(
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
                        ));
                    }
                    _ => anyhow::bail!(
                        "HUB_DEPLOYMENT_ID, HUB_RELEASE_RECEIPT_KEY_ID, HUB_RELEASE_RECEIPT_KEY_FILE, HUB_CHANNEL_RECEIPT_KEY_ID, HUB_CHANNEL_RECEIPT_KEY_FILE, HUB_RELEASE_PUBLICATION_KEYS_FILE, and HUB_QUALIFICATION_KEYS_FILE must be configured together when release evidence is enabled"
                    ),
                }
            }
            let jwt_keys = if let Some(path) = jwt_secret_file {
                let secret = aos_hub_native::auth::seal::read_secret_file(&path)
                    .with_context(|| format!("reading JWT signing secret at {}", path.display()))?;
                anyhow::ensure!(
                    secret.len() >= 32,
                    "JWT signing secret must contain at least 32 bytes"
                );
                aos_hub_native::auth::jwt::JwtKeys::from_secret(&secret)
            } else if !dev {
                let secret = aos_hub_native::auth::seal::load_or_create_jwt_secret(&root)?;
                tracing::warn!(
                    path = %root.join("jwt.key").display(),
                    "HUB_JWT_SECRET_FILE / --jwt-secret-file was omitted in non-dev mode; using persisted auto-generated key under hub root (configure --jwt-secret-file explicitly for production)"
                );
                aos_hub_native::auth::jwt::JwtKeys::from_secret(&secret)
            } else {
                app_state.auth.jwt_keys.clone()
            };
            app_state.auth = Arc::new(aos_hub_native::auth::extract::AuthState {
                db: Arc::clone(&app_state.db),
                jwt_keys,
                access_token_ttl: app_state.auth.access_token_ttl,
                ratelimit: Arc::clone(&app_state.ratelimit),
                trusted_proxy: app_state.trusted_proxy,
            });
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
            if let Some(snapshots) = app_state.image_snapshots.clone() {
                let snapshot_db = Arc::clone(&app_state.db);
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
            app_state.route_reservation_keyring = Some(route_reservation_keyring);
            if let Some(path) = delivery_attestation_key_file {
                let key =
                    aos_hub_native::auth::seal::read_secret_file(&path).with_context(|| {
                        format!("reading delivery attestation key at {}", path.display())
                    })?;
                app_state.delivery_attestation_verifier = Some(Arc::new(
                    aos_hub_service::delivery_attestation::IngressAssertionVerifier::new(&key)
                        .context("invalid delivery attestation key")?,
                ));
            }
            // In dev mode the "check your email" page shows the magic link
            // inline (the default LogMailer logs rather than sends).
            app_state.dev = dev;
            // Seal at-rest secrets (OIDC client secrets and the isolated draft
            // signing seed) with a real AES-256-GCM sealer (or multi-key
            // keyring) keyed by the persisted instance key. `--dev` keeps the
            // reproducible XOR placeholder so local testing does not depend on
            // a generated key file.
            if !dev {
                app_state.sealer = aos_hub_native::auth::seal::instance_sealer(&root)?.into();
            }
            if let Some(path) = secret_version_manifest_file {
                app_state.secret_versions =
                    aos_hub_native::coreports::load_secret_version_manifest(&path)?;
            }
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
            index_all(&app_state.db, index_surfaces.as_ref()).await;
            prune_expired_invitation_secrets(&app_state.db).await;
            prune_expired_oidc_flows(&app_state.db).await;

            // `--reindex-interval 0` disables ONLY periodic reindexing; mirror
            // syncing, auth-artifact pruning, and expired-org purging continue
            // on their own supervised housekeeping cadence.
            if reindex_interval > 0 {
                let db = Arc::clone(&app_state.db);
                let index_surfaces_loop = Arc::clone(&index_surfaces);
                supervisor.spawn_periodic(
                    "periodic-reindex",
                    std::time::Duration::from_secs(reindex_interval),
                    false,
                    move || {
                        let db = Arc::clone(&db);
                        let index_surfaces = Arc::clone(&index_surfaces_loop);
                        async move {
                            index_all(&db, index_surfaces.as_ref()).await;
                        }
                    },
                );
            }
            {
                let db = Arc::clone(&app_state.db);
                let mirror_work = hybrid_runtime.as_ref().map(|(_, _, work)| Arc::clone(work));
                supervisor.spawn_periodic(
                    "periodic-housekeeping",
                    std::time::Duration::from_secs(60),
                    false,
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
                            match aos_hub_native::export::purge_expired_orgs(&db, now_secs()).await
                            {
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
            let (endpoint, dev_loopback_dns) = match std::env::var("HUB_DNS_JSON_ENDPOINT") {
                Ok(value) if !value.trim().is_empty() => (value, false),
                _ if dev => (
                    serve_helpers::spawn_dev_dns_json_stub(supervisor.token()).await?,
                    true,
                ),
                _ => anyhow::bail!("HUB_DNS_JSON_ENDPOINT is required for domain verification"),
            };
            let tls_verifier = aos_hub_service::topology_probe::DomainTlsProbeVerifier::new();
            let signer_manifest_path = match domain_probe_signer_manifest_file {
                Some(path) => path,
                None if dev => serve_helpers::ensure_dev_domain_probe_signers(&root)?,
                None => anyhow::bail!(
                    "HUB_DOMAIN_PROBE_SIGNER_MANIFEST_FILE is required for domain verification"
                ),
            };
            let signer_manifest_loader =
                serve_helpers::make_reloadable_secret_file_loader(signer_manifest_path);
            app_state.domain_probe_terminator = Some(Arc::new(
                aos_hub_service::topology_probe::ManifestDomainProbeTerminatorProvider::from_reloadable_loader(
                    "native_file",
                    signer_manifest_loader,
                )
                .context("invalid native domain-probe signer manifest")?,
            ));
            let route_http: Arc<dyn aos_hub_service::web::console::ports::HttpClient> = Arc::new(
                aos_hub_native::coreports::HubHttpClient::new(app_state.http.clone()),
            );
            app_state.identity_domain_verifier = Some(Arc::new(
                aos_hub_service::topology_probe::DnsJsonIdentityDomainVerifier::new(
                    Arc::clone(&route_http),
                    endpoint.clone(),
                ),
            ));
            let mut controller = if dev_loopback_dns {
                aos_hub_service::topology_probe::DomainProbeController::new_dev_loopback(
                    Arc::clone(&app_state.db),
                    Arc::clone(&route_http),
                    tls_verifier,
                    endpoint,
                    "native-hub",
                )?
            } else {
                aos_hub_service::topology_probe::DomainProbeController::new(
                    Arc::clone(&app_state.db),
                    Arc::clone(&route_http),
                    tls_verifier,
                    endpoint,
                    "native-hub",
                )?
            };
            let credential_probe: Arc<
                dyn aos_hub_service::topology_probe::StorageCredentialProbeProvider,
            > = if let Some((_, _, work)) = &hybrid_runtime {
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
                (Some(_), Some(_)) => anyhow::bail!(
                    "HUB_CLOUDFLARE_API_TOKEN and HUB_CLOUDFLARE_API_TOKEN_FILE conflict"
                ),
            };
            if let Some(token) = cloudflare_api_token {
                anyhow::ensure!(!token.is_empty(), "Cloudflare API token file is empty");
                let api = Arc::new(
                    aos_hub_native::coreports::CloudflareControlPlaneClient::new(token).await?,
                );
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

            let inventory_db = Arc::clone(&app_state.db);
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
                            app_state.http.clone(),
                            app_state.image_snapshots.clone(),
                        )
                        .with_credentials(Arc::clone(&app_state.secret_versions)),
                    ),
                    Arc::new(
                        aos_hub_native::coreports::HubSurfaceWriteProvider::new(
                            Arc::clone(&inventory_db),
                            app_state.http.clone(),
                        )
                        .with_credentials(Arc::clone(&app_state.secret_versions)),
                    ),
                )
            };

            let placement_scans = Arc::new(
                aos_hub_service::placement_scan::PlacementScanController::new(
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
                supervisor.spawn_periodic(
                    "registry-delete-and-placement-scan",
                    std::time::Duration::from_secs(2),
                    true,
                    move || {
                        let registry_deletions = Arc::clone(&registry_deletions);
                        let placement_scans = Arc::clone(&placement_scans);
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
                let direct_upload_reaper = Arc::new(
                    aos_hub_service::direct_upload_reaper::DirectUploadReaper::new(Arc::clone(
                        &inventory_db,
                    )),
                );
                let inventory_surfaces = Arc::clone(&inventory_surfaces);
                let inventory_writers = Arc::clone(&inventory_writers);
                let oci_gc_controller = Arc::clone(&oci_gc_controller);
                let conditional_delete_probes = Arc::clone(&conditional_delete_probes);
                let gc_actor = if hybrid {
                    "hybrid-oci-gc"
                } else {
                    "native-oci-gc"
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
                        let conditional_delete_probes = Arc::clone(&conditional_delete_probes);
                        async move {
                            if let Err(error) = direct_upload_reaper.reap(now_secs()).await {
                                tracing::warn!(
                                    error = %format!("{error:#}"),
                                    "expired direct upload reaper pass failed"
                                );
                            }
                            if let Err(error) =
                                aos_hub_service::retention_prune::RetentionPruneController::new(
                                    Arc::clone(&inventory_db),
                                )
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
                            if let Err(error) =
                                aos_hub_service::cache_scan::reap_due_cache_tombstones(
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
                            if let Err(error) =
                                aos_hub_service::cache_scan::recover_expired_cache_writes(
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
                                if let Err(error) =
                                    conditional_delete_probes.run_due(now_secs(), 10).await
                                {
                                    tracing::warn!(
                                        error = %format!("{error:#}"),
                                        "conditional-delete capability probe failed"
                                    );
                                }
                            } else if hybrid {
                                if let Err(error) =
                                    conditional_delete_probes.run_due(now_secs(), 10).await
                                {
                                    tracing::warn!(
                                        error = %format!("{error:#}"),
                                        "hybrid conditional-delete probe failed"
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
            let (maintenance_queue, maintenance_rx) =
                aos_hub_native::coreports::NativeMaintenanceQueue::bounded(64);
            let maintenance_ctx = serve_helpers::MaintenanceContext {
                db: Arc::clone(&app_state.db),
                index_surfaces: Arc::clone(&index_surfaces),
                surfaces: Arc::clone(&inventory_surfaces),
                writers: Arc::clone(&inventory_writers),
                domain_controller,
                cache_gc,
                oci_gc: oci_gc_controller,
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
                    let mut heartbeat_tick =
                        tokio::time::interval(std::time::Duration::from_secs(30));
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
            app_state.maintenance_jobs = Some(Arc::new(maintenance_queue));
            app_state.supervisor = Some(Arc::clone(&supervisor));
            // The console footer label is single-sourced in core; set it to this
            // binary's name + version so the footer reflects the serving hub.
            aos_hub_native::ui::render::set_app_version(concat!(
                "aos-hub ",
                env!("CARGO_PKG_VERSION")
            ));
            let state = Arc::new(app_state);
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
                            aos_hub_native::webhook::deliver_due_pass(&db, &http, secrets.as_ref())
                                .await;
                        }
                    },
                );
            }
            tracing::info!(%listen, root = %root.display(), "aos-hub serving");
            // `into_make_service_with_connect_info` injects the TCP peer
            // address as `ConnectInfo<SocketAddr>` so the rate limiter keys on
            // the real client when no trusted proxy fronts the hub.
            let serve_result = if let Some((certificate, private_key, server_name)) = tls {
                let tls_listener = aos_hub_native::native_tls::NativeTlsListener::new(
                    listener,
                    &certificate,
                    &private_key,
                    server_name.clone(),
                )?;
                let transport = aos_hub_service::connect::VerifiedTransport {
                    scheme: "https".to_owned(),
                    ingress_kind: "hub".to_owned(),
                    tls_identity: Some(aos_hub_db::db::InboundEndpointHost::Domain(server_name)),
                };
                let app = match hybrid_runtime {
                    Some((deployment_id, key, work)) => {
                        aos_hub_native::server::router_with_hybrid_upload_mode(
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
                        aos_hub_native::server::router_with_transport(state, Some(transport)).await
                    }
                };
                let app = aos_hub_native::server::with_optional_body_inventory(app)?;
                axum::serve(
                    tls_listener,
                    app.into_make_service_with_connect_info::<aos_hub_native::native_tls::NativeTlsPeer>(),
                )
                .with_graceful_shutdown(aos_hub_native::supervisor::shutdown_signal())
                .await
            } else {
                let app = match hybrid_runtime {
                    Some((deployment_id, key, work)) => {
                        aos_hub_native::server::router_with_hybrid_upload_mode(
                            state,
                            key,
                            deployment_id,
                            work,
                            direct_runtime,
                            hybrid_upload_mode,
                        )
                        .await
                    }
                    None => router(state).await,
                };
                let app = aos_hub_native::server::with_optional_body_inventory(app)?;
                axum::serve(
                    listener,
                    app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
                )
                .with_graceful_shutdown(aos_hub_native::supervisor::shutdown_signal())
                .await
            };
            supervisor
                .shutdown(std::time::Duration::from_secs(10))
                .await;
            serve_result?;
        }
        Command::ReSeal {
            old_key_file,
            new_key_file,
            force,
        } => {
            let db = open_db(&cli.root, &cli.target, cli.database_url.as_deref()).await?;
            let encrypt_sealer = match new_key_file {
                Some(path) => aos_hub_native::auth::seal::sealer_from_file(&path)?,
                None => {
                    let root = match &cli.root {
                        Some(root) => root.clone(),
                        None if std::env::var_os("AOS_HUB_SECRET_KEY_FILE").is_some() => {
                            PathBuf::from(".")
                        }
                        None => anyhow::bail!(
                            "re-seal requires --new-key-file, AOS_HUB_SECRET_KEY_FILE, or --root"
                        ),
                    };
                    aos_hub_native::auth::seal::instance_sealer(&root)?
                }
            };
            let decrypt_sealer = match old_key_file {
                Some(path) => Some(aos_hub_native::auth::seal::sealer_from_file(&path)?),
                None => None,
            };
            let report = aos_hub_native::auth::seal::reseal_database_secrets(
                &db,
                decrypt_sealer.as_deref().unwrap_or(encrypt_sealer.as_ref()),
                encrypt_sealer.as_ref(),
                force,
            )
            .await?;
            println!(
                "re-seal complete: rotated={}, already_current={}, skipped_concurrent={}",
                report.rotated, report.already_current, report.skipped_concurrent
            );
        }
        Command::Index(arguments) => {
            indexing::run(
                arguments,
                &cli.root,
                &cli.target,
                cli.database_url.as_deref(),
            )
            .await?;
        }
        Command::Init {
            root_email,
            root_password,
            root_password_stdin,
            root_password_file,
        } => {
            // `open_db` opens and migrates the local database. Worker HubDb
            // bootstrap is handled by the Worker command family.
            let db = open_db(&cli.root, &cli.target, cli.database_url.as_deref()).await?;
            let database = if cli.database_url.is_some() {
                "configured native database"
            } else {
                "local SQLite database"
            };
            println!("schema migrated ({database})");
            if let Some(email) = root_email {
                let plaintext = read_password(
                    root_password,
                    root_password_stdin,
                    root_password_file.as_deref(),
                )?;
                let (email, id) = ensure_root(&db, &email, &plaintext).await?;
                println!("root admin '{email}' ready (user id {id})");
            }
        }
        Command::ResetRoot {
            email,
            password,
            password_stdin,
            password_file,
        } => {
            let db = open_db(&cli.root, &cli.target, cli.database_url.as_deref()).await?;
            let plaintext = read_password(password, password_stdin, password_file.as_deref())?;
            let (email, id) = ensure_root(&db, &email, &plaintext).await?;
            println!("reset root password for '{email}' (user id {id})");
        }
        Command::Schema { command } => match command {
            SchemaCommand::Dump => {
                let stmts = aos_hub_native::db::migration_statements();
                println!("{}", serde_json::to_string_pretty(&stmts)?);
            }
        },
        Command::Worker { command } => {
            run_worker_command(&cli.root, command).await?;
        }
    }
    Ok(())
}

/// Creates-or-updates the root admin's password, running the exact `Database`
/// user/password path the native `user set-password` uses (so it works
/// identically over any `--target` backend).
///
/// Returns the normalised email and the user id.
///
/// # Errors
///
/// Returns an error if the password is empty, or any database step fails.
async fn ensure_root(db: &Database, email: &str, plaintext: &str) -> Result<(String, i64)> {
    let email = email.trim().to_lowercase();
    if plaintext.is_empty() {
        anyhow::bail!("password must not be empty");
    }
    let user_id = db.find_or_create_user(&email).await?;
    let hash = aos_hub_native::auth::password::hash_password(plaintext)?;
    db.set_user_password(user_id, &hash).await?;
    // Grant the root admin `Owner` at the canonical instance scope so it is a
    // true instance administrator: `Role::Owner` carries `Permission::IamAdmin`
    // at root, which authorizes creating organizations and administering the
    // whole instance. Without this the bootstrapped account can log in but, under
    // the default invite-only signup policy, cannot create an org or do anything.
    db.grant_membership(
        "user",
        user_id,
        aos_hub_native::domain::Scope::root().as_str(),
        aos_hub_native::domain::Role::Owner.as_str(),
    )
    .await?;
    Ok((email, user_id))
}

/// Dispatches the `worker` subcommands (provision/deploy/install) for the
/// selected hosting provider.
///
/// # Errors
///
/// Returns an error if the provider is unsupported, asset resolution fails, or
/// any provisioning/deploy/migration step fails.
async fn run_worker_command(_root: &Option<PathBuf>, command: WorkerCommand) -> Result<()> {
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

/// Current Unix time in seconds.
fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Generates a unique per-instance `(collector_id, idempotency_prefix)` pair
/// for the OCI provider inventory loop so two native/hybrid replicas never
/// share static collector or seed identities.
fn inventory_collector_identities(hybrid: bool) -> (String, String) {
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

/// Index every registered registry, logging failures without aborting.
async fn index_all(db: &Database, surfaces: &dyn aos_hub_service::fetch::SurfaceProvider) {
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

fn resolve_root(root: Option<PathBuf>, dev: bool) -> Result<PathBuf> {
    let root = match root {
        Some(root) => root,
        None if dev => PathBuf::from(".aos-hub"),
        None => anyhow::bail!("--root is required (or use `serve --dev`)"),
    };
    std::fs::create_dir_all(&root)
        .with_context(|| format!("creating hub root {}", root.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        let metadata = std::fs::symlink_metadata(&root)
            .with_context(|| format!("inspecting hub root {}", root.display()))?;
        anyhow::ensure!(
            metadata.file_type().is_dir() && !metadata.file_type().is_symlink(),
            "hub root must be a directory, not a link"
        );
        anyhow::ensure!(
            metadata.uid() == rustix::process::geteuid().as_raw(),
            "hub root must be owned by the effective user"
        );
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("securing hub root {}", root.display()))?;
    }
    Ok(root)
}

/// Opens the configured native database for the closed `local` target.
///
/// # Errors
///
/// Returns an error for an unknown target, unsupported database URL, or failed
/// connection or migration.
async fn open_db(
    root: &Option<PathBuf>,
    target: &str,
    database_url: Option<&str>,
) -> Result<Database> {
    if target == "local" {
        if let Some(database_url) = database_url {
            return Database::connect(database_url).await;
        }
        let root = resolve_root(root.clone(), false)?;
        return Database::open(&root.join("hub.db")).await;
    }
    // The Cloudflare hub's system of record is HubDb Durable Object SQLite,
    // administered through Worker endpoints rather than opened by this CLI.
    // `open_db` therefore serves only the local native-hub database.
    anyhow::bail!(
        "unknown --target '{target}' (expected: local). Use `aos-hub worker …` \
         (bootstrap-root / deploy) or the Worker API for a Cloudflare deployment."
    )
}

#[cfg(test)]
mod production_vm_coverage {
    use std::fs;
    use std::path::Path;

    use clap::{Command as ClapCommand, CommandFactory as _, Parser as _};

    use super::{Cli, Command, WorkerCommand};

    fn mirror_activation_arguments() -> Vec<&'static str> {
        vec![
            "aos-hub",
            "worker",
            "activate-hybrid-mirror",
            "--name",
            "storage-executor",
            "--bucket",
            "registry-private",
            "--deployment-id",
            "deployment-1",
            "--external-url",
            "https://hub.example.test",
            "--native-origin-url",
            "https://native.example.test",
            "--direct-upload-guard-key-file",
            "guard.key",
            "--mirror-acceptance-file",
            "reviewed-mirror.json",
            "--mirror-qualification-public-key-file",
            "reviewer.pub",
            "--mirror-acceptance-namespace-id",
            "mirror-review-registry",
        ]
    }

    #[test]
    fn mirror_activation_selects_reviewed_files_and_optional_pack_purpose() {
        let mut arguments = mirror_activation_arguments();
        arguments.extend(["--mirror-pack-acceptance-file", "reviewed-pack.json"]);

        let parsed = Cli::try_parse_from(arguments).unwrap();
        let Command::Worker {
            command: WorkerCommand::ActivateHybridMirror(args),
        } = parsed.command
        else {
            panic!("expected explicit mirror activation");
        };
        assert_eq!(
            args.mirror_acceptance_file,
            Path::new("reviewed-mirror.json")
        );
        assert_eq!(
            args.mirror_pack_acceptance_file.as_deref(),
            Some(Path::new("reviewed-pack.json"))
        );
        assert_eq!(args.direct_upload_guard_key_file, Path::new("guard.key"));
    }

    #[test]
    fn mirror_trust_selection_requires_both_public_key_and_namespace() {
        let mut arguments = mirror_activation_arguments();
        arguments.truncate(arguments.len() - 2);
        assert!(Cli::try_parse_from(arguments).is_err());
    }

    fn parsed_container_capabilities(arguments: &[&str]) -> [bool; 5] {
        match Cli::try_parse_from(arguments).unwrap().command {
            Command::Serve {
                oci_pull_enabled,
                oci_push_enabled,
                oci_verified_publication_enabled,
                oci_administration_enabled,
                oci_gc_enabled,
                ..
            } => [
                oci_pull_enabled,
                oci_push_enabled,
                oci_verified_publication_enabled,
                oci_administration_enabled,
                oci_gc_enabled,
            ],
            Command::Worker {
                command: WorkerCommand::Install(arguments) | WorkerCommand::Deploy(arguments),
            } => [
                arguments.oci_pull_enabled,
                arguments.oci_push_enabled,
                arguments.oci_verified_publication_enabled,
                arguments.oci_administration_enabled,
                arguments.oci_gc_enabled,
            ],
            _ => panic!("expected a native or Worker deployment command"),
        }
    }

    #[test]
    fn hybrid_upload_mode_requires_an_explicit_supported_selection() {
        use aos_hub_db::hybrid_upload::HybridUploadMode;

        for (arguments, expected) in [
            (vec!["aos-hub", "serve"], None),
            (
                vec!["aos-hub", "serve", "--hybrid-upload-mode", "worker_proxy"],
                Some(HybridUploadMode::WorkerProxy),
            ),
            (
                vec!["aos-hub", "serve", "--hybrid-upload-mode", "direct"],
                Some(HybridUploadMode::Direct),
            ),
        ] {
            let Command::Serve {
                hybrid_upload_mode, ..
            } = Cli::try_parse_from(arguments).unwrap().command
            else {
                panic!("expected serve command");
            };
            assert_eq!(hybrid_upload_mode, expected);
        }

        assert!(
            Cli::try_parse_from(["aos-hub", "serve", "--hybrid-upload-mode", "fallback"]).is_err()
        );
    }

    #[test]
    fn native_and_worker_oci_defaults_support_independent_explicit_opt_outs() {
        for prefix in [
            vec!["aos-hub", "serve"],
            vec!["aos-hub", "worker", "install"],
            vec!["aos-hub", "worker", "deploy"],
        ] {
            assert_eq!(parsed_container_capabilities(&prefix), [true; 5]);

            let mut explicit_enable = prefix.clone();
            explicit_enable.push("--oci-pull-enabled");
            assert_eq!(parsed_container_capabilities(&explicit_enable), [true; 5]);

            for (index, flag) in [
                "--oci-pull-enabled=false",
                "--oci-push-enabled=false",
                "--oci-verified-publication-enabled=false",
                "--oci-administration-enabled=false",
                "--oci-gc-enabled=false",
            ]
            .into_iter()
            .enumerate()
            {
                let mut arguments = prefix.clone();
                arguments.push(flag);
                let mut expected = [true; 5];
                expected[index] = false;

                assert_eq!(parsed_container_capabilities(&arguments), expected);
            }
        }
    }

    #[test]
    fn parses_closed_worker_recovery_commands() {
        let backup = Cli::try_parse_from([
            "aos-hub",
            "worker",
            "backup-bookmark",
            "--url",
            "https://aos.andyl.org",
            "--timestamp-ms",
            "1788541200000",
        ])
        .expect("backup command must parse");
        let Command::Worker {
            command: WorkerCommand::BackupBookmark(backup),
        } = backup.command
        else {
            panic!("expected backup-bookmark command");
        };
        assert_eq!(backup.timestamp_ms, Some(1_788_541_200_000.0));

        let restore = Cli::try_parse_from([
            "aos-hub",
            "worker",
            "restore-bookmark",
            "--url",
            "https://aos.andyl.org",
            "--bookmark",
            "0000007b-0000b26e",
            "--confirm-database-instance",
            "hub-v2",
            "--confirm-deployment-id",
            "deployment-1",
        ])
        .expect("restore command must parse");
        let Command::Worker {
            command: WorkerCommand::RestoreBookmark(restore),
        } = restore.command
        else {
            panic!("expected restore-bookmark command");
        };
        assert_eq!(restore.confirm_database_instance, "hub-v2");
        assert_eq!(restore.confirm_deployment_id, "deployment-1");

        assert!(Cli::try_parse_from([
            "aos-hub",
            "worker",
            "restore-bookmark",
            "--url",
            "https://aos.andyl.org",
            "--bookmark",
            "0000007b-0000b26e",
        ])
        .is_err());
    }

    fn collect_native_leaves(
        command: &ClapCommand,
        prefix: &mut Vec<String>,
        leaves: &mut Vec<String>,
    ) {
        let visible = command
            .get_subcommands()
            .filter(|subcommand| {
                !subcommand.is_hide_set()
                    && !(prefix.is_empty() && subcommand.get_name() == "worker")
            })
            .collect::<Vec<_>>();
        if visible.is_empty() {
            leaves.push(prefix.join(" "));
            return;
        }

        for subcommand in visible {
            prefix.push(subcommand.get_name().to_string());
            collect_native_leaves(subcommand, prefix, leaves);
            prefix.pop();
        }
    }

    enum NativeCommandQualification {
        NativeOperationsVm,
        OfflineSnapshotCustody {
            dispatch_arm: &'static str,
            operation: &'static str,
            fixture: &'static str,
        },
        OfflineSealRotation {
            dispatch_arm: &'static str,
            operation: &'static str,
            fixture: &'static str,
        },
    }

    fn command_qualification(leaf: &str) -> NativeCommandQualification {
        match leaf {
            "re-seal" => NativeCommandQualification::OfflineSealRotation {
                dispatch_arm: "Command::ReSeal",
                operation: "reseal_database_secrets",
                fixture: "async fn reseal_rotates_legacy_and_old_key_rows_without_touching_current()",
            },
            "snapshot capture-sqlite" => NativeCommandQualification::OfflineSnapshotCustody {
                dispatch_arm: "SnapshotCommand::CaptureSqlite",
                operation: "workflow::capture",
                fixture: "async fn actual_capture_publishes_private_files_and_verifies_without_source_mutation()",
            },
            "snapshot capture-postgres" => NativeCommandQualification::OfflineSnapshotCustody {
                dispatch_arm: "SnapshotCommand::CapturePostgres",
                operation: "workflow::capture_postgres",
                fixture: "async fn actual_postgres_capture_and_private_sqlite_readback_preserve_originals()",
            },
            "snapshot derive-object-requirements" => {
                NativeCommandQualification::OfflineSnapshotCustody {
                    dispatch_arm: "SnapshotCommand::DeriveObjectRequirements",
                    operation: "inventory::derive_object_requirements",
                    fixture: "async fn actual_sqlite_capture_projects_private_requirements_and_refuses_mismatch()",
                }
            }
            "snapshot verify-object-requirements" => {
                NativeCommandQualification::OfflineSnapshotCustody {
                    dispatch_arm: "SnapshotCommand::VerifyObjectRequirements",
                    operation: "inventory::verify_object_requirements",
                    fixture: "async fn actual_sqlite_capture_projects_private_requirements_and_refuses_mismatch()",
                }
            }
            "snapshot verify-capture" => NativeCommandQualification::OfflineSnapshotCustody {
                dispatch_arm: "SnapshotCommand::VerifyCapture",
                operation: "workflow::verify",
                fixture: "async fn actual_capture_publishes_private_files_and_verifies_without_source_mutation()",
            },
            "snapshot restore-sqlite" => NativeCommandQualification::OfflineSnapshotCustody {
                dispatch_arm: "SnapshotCommand::RestoreSqlite",
                operation: "restore_sqlite",
                fixture: "async fn capture_verify_and_restore_sqlite_roundtrip_preserves_data_and_refuses_overwrite()",
            },
            "snapshot restore-postgres" => NativeCommandQualification::OfflineSnapshotCustody {
                dispatch_arm: "SnapshotCommand::RestorePostgres",
                operation: "restore_postgres",
                fixture: "async fn capture_verify_and_restore_sqlite_roundtrip_preserves_data_and_refuses_overwrite()",
            },
            "snapshot backup-sqlite" => NativeCommandQualification::OfflineSnapshotCustody {
                dispatch_arm: "SnapshotCommand::BackupSqlite",
                operation: "backup_sqlite_online",
                fixture: "async fn online_vacuum_into_produces_snapshot_readable_backup_and_refuses_overwrite()",
            },
            _ => NativeCommandQualification::NativeOperationsVm,
        }
    }

    #[test]
    fn every_native_command_leaf_has_executable_qualification_ownership() {
        let mut leaves = Vec::new();
        collect_native_leaves(&Cli::command(), &mut Vec::new(), &mut leaves);
        leaves.sort();

        let repository = Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .find(|candidate| candidate.join("crates/Cargo.toml").is_file())
            .expect("native operation coverage requires the AOS source workspace");
        let source = fs::read_to_string(repository.join("tests/vm/hub-native-operations.nix"))
            .expect("native Hub operation test must be readable")
            .lines()
            .filter(|line| !line.trim_start().starts_with('#'))
            .collect::<Vec<_>>()
            .join(" ")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        let snapshot_dispatch =
            fs::read_to_string(repository.join("crates/hub/aos-hub-native/src/snapshot_input.rs"))
                .expect("offline snapshot command dispatch must be readable");
        let snapshot_qualification =
            fs::read_to_string(repository.join("crates/hub/aos-hub-native/src/snapshot/tests.rs"))
                .expect("offline snapshot custody qualification must be readable");
        let snapshot_qualification = format!(
            "{}\n{}\n{}\n{}",
            snapshot_qualification,
            fs::read_to_string(
                repository.join("crates/hub/aos-hub-native/src/snapshot/inventory/tests.rs")
            )
            .expect("object requirements qualification must be readable"),
            fs::read_to_string(
                repository.join("crates/hub/aos-hub-native/src/snapshot/restore.rs")
            )
            .expect("snapshot restore qualification must be readable"),
            fs::read_to_string(
                repository.join("crates/hub/aos-hub-db/src/backend/sqlite_snapshot.rs")
            )
            .expect("sqlite backup qualification must be readable")
        );
        let main_source =
            fs::read_to_string(repository.join("crates/hub/aos-hub-native/src/main.rs"))
                .expect("main.rs must be readable");
        let seal_source =
            fs::read_to_string(repository.join("crates/hub/aos-hub-native/src/auth/seal.rs"))
                .expect("seal.rs must be readable");
        let missing = leaves
            .into_iter()
            .filter(|leaf| match command_qualification(leaf) {
                NativeCommandQualification::NativeOperationsVm => !source.contains(leaf),
                NativeCommandQualification::OfflineSnapshotCustody {
                    dispatch_arm,
                    operation,
                    fixture,
                } => {
                    // These commands run before Hub initialization. Their real
                    // encrypted capture/readback and custody qualification has
                    // its own executable fixture rather than a running server.
                    !snapshot_dispatch.contains(dispatch_arm)
                        || !snapshot_dispatch.contains(operation)
                        || !snapshot_qualification.contains(fixture)
                        || !snapshot_qualification.contains(operation)
                }
                NativeCommandQualification::OfflineSealRotation {
                    dispatch_arm,
                    operation,
                    fixture,
                } => {
                    !main_source.contains(dispatch_arm)
                        || !main_source.contains(operation)
                        || !seal_source.contains(fixture)
                        || !seal_source.contains(operation)
                }
            })
            .collect::<Vec<_>>();

        assert!(
            missing.is_empty(),
            "native aos-hub commands without executable qualification ownership:\n{}",
            missing.join("\n")
        );
    }

    #[test]
    fn inventory_collector_identities_are_unique_per_instance() {
        let (native_a, seed_a) = super::inventory_collector_identities(false);
        let (native_b, seed_b) = super::inventory_collector_identities(false);
        assert!(native_a.starts_with("native-oci-inventory-"));
        assert!(seed_a.starts_with("native-inventory-"));
        assert_ne!(native_a, native_b);
        assert_ne!(seed_a, seed_b);

        let (hybrid_a, hybrid_seed_a) = super::inventory_collector_identities(true);
        let (hybrid_b, hybrid_seed_b) = super::inventory_collector_identities(true);
        assert!(hybrid_a.starts_with("hybrid-oci-inventory-"));
        assert!(hybrid_seed_a.starts_with("hybrid-inventory-"));
        assert_ne!(hybrid_a, hybrid_b);
        assert_ne!(hybrid_seed_a, hybrid_seed_b);
    }
}
