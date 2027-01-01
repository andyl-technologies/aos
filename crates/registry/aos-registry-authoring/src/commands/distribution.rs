//! Static cache, web-surface, git-origin, and upload-authentication commands for `apr`.

use std::path::PathBuf;

use aos_registry_format::consumer::RegistryUploadAuthConfig;
use clap::{Args, Subcommand};

/// Static cache subcommands.
#[derive(Subcommand)]
pub enum CacheCommand {
    /// Generate static narinfo/NAR files for every registry store path
    Generate(Box<CacheGenerateArgs>),
    /// Garbage-collect old internally staged static-cache files
    Gc {
        /// Registry to operate on
        #[arg(long)]
        registry: Option<String>,
        /// Maximum unused age in days before deleting a staged narinfo/NAR pair
        #[arg(long = "max-age")]
        max_age: Option<u64>,
        /// Report candidates without deleting them
        #[arg(long)]
        dry_run: bool,
    },
}

/// Arguments for `apr cache generate`.
#[derive(Args)]
pub struct CacheGenerateArgs {
    /// Output directory for generated static cache files
    #[arg(long)]
    pub output: Option<PathBuf>,
    /// Nix narinfo signing key file in `name:base64-secret` form
    #[arg(long)]
    pub key: Option<PathBuf>,
    /// OpenSSH private key used to sign a cache-pointer commit
    #[arg(long = "registry-key", conflicts_with = "registry_key_id")]
    pub registry_key: Option<String>,
    /// Active roster key id used to sign a cache-pointer commit
    #[arg(long = "registry-key-id", conflicts_with = "registry_key")]
    pub registry_key_id: Option<String>,
    /// Public cache URL to add to the committed registry cache stack.
    #[arg(long)]
    pub cache_url: Option<String>,
    /// Backend URL to upload generated files to; repeat for multiple destinations
    /// (file://, s3://, sftp://, http://; default: the upload_urls persisted by
    /// `origin config`)
    #[arg(long = "upload-url")]
    pub upload_urls: Vec<String>,
    /// Authentication and backend-specific upload options
    #[command(flatten)]
    pub auth: CacheUploadAuthArgs,
    /// Priority for generated nix-cache-info.
    #[arg(long, default_value = "40")]
    pub priority: u32,
    /// Do not commit registry.toml after updating the cache stack.
    #[arg(long)]
    pub no_commit: bool,
    /// Registry to operate on
    #[arg(long)]
    pub registry: Option<String>,
    /// Parallel compression jobs for the static cache (default: CPU count)
    #[arg(long)]
    pub jobs: Option<usize>,
    /// Regenerate and re-upload paths even when local or remote entries exist
    #[arg(long = "no-skip")]
    pub no_skip: bool,
}

/// Static web-surface subcommands.
///
/// The web surface is the registry's on-CDN, no-JS browse tier: a registry
/// serves content-bearing `index.html`, JSON snapshots under `web/`, and
/// `browse/<name>.html` pages from its own bucket, with zero hub in the
/// serving path. `apr web generate` is the producer-side analogue of
/// `apr cache generate`.
#[derive(Subcommand)]
pub enum WebCommand {
    /// Generate the static no-JS web surface (index.html, JSON snapshots,
    /// browse pages) from the committed registry tree
    Generate {
        /// Output directory for the generated web surface (default: a
        /// `web` directory beside the registry clone)
        #[arg(long)]
        output: Option<PathBuf>,
        /// Branding name shown on pages and in config.json (default: the
        /// registry.toml name)
        #[arg(long)]
        name: Option<String>,
        /// Optional hub base URL the SPA connects to, recorded in config.json
        #[arg(long = "hub-url")]
        hub_url: Option<String>,
        /// Optional accent color for the SPA theme, recorded in config.json
        #[arg(long)]
        accent: Option<String>,
        /// Optional path to a built Leptos CSR SPA dist (the output of
        /// `trunk build --release` in crates/registry/aos-registry-web); when given,
        /// its wasm/js/css are staged into web/ and the generated pages load
        /// them, progressively enhancing the no-JS floor
        #[arg(long = "spa-dist")]
        spa_dist: Option<PathBuf>,
        /// Backend URL to upload generated files to; repeat for multiple
        /// destinations (file://, s3://, sftp://, http://; default: the
        /// upload_urls persisted by `origin config`)
        #[arg(long = "upload-url")]
        upload_urls: Vec<String>,
        /// Authentication and backend-specific upload options
        #[command(flatten)]
        auth: CacheUploadAuthArgs,
        /// Registry to operate on
        #[arg(long)]
        registry: Option<String>,
    },
}

/// Static git-origin subcommands.
#[derive(Subcommand)]
pub enum OriginCommand {
    /// Prepare bounded index bundles in an already materialized static surface
    PrepareIndexBundles {
        /// Static registry surface directory containing the root objects store
        #[arg(long)]
        surface_dir: PathBuf,
    },
    /// Upload the dumb-HTTP git origin surface to one or more destinations
    Upload {
        /// Backend URL to upload static origin files to; repeat for multiple destinations
        /// (file://, s3://, sftp://, http://; default: the upload_urls persisted by
        /// `origin config`)
        #[arg(long = "upload-url")]
        upload_urls: Vec<String>,
        /// Optional generated static Nix-cache directory to upload beside the git origin
        #[arg(long = "cache-dir")]
        cache_dir: Option<PathBuf>,
        /// Authentication and backend-specific upload options
        #[command(flatten)]
        auth: CacheUploadAuthArgs,
        /// Registry to operate on
        #[arg(long)]
        registry: Option<String>,
    },
    /// Show or persist producer upload defaults ([registry.upload_auth]) for `origin upload`, `cache generate`, and `release`
    Config {
        /// Default backend URL to upload to; repeat for multiple destinations,
        /// replaces the stored list (file://, s3://, sftp://, http://)
        #[arg(long = "upload-url")]
        upload_urls: Vec<String>,
        /// AOS provisioning token for AOS cache backends (persisted in plaintext; prefer --token-file or AOS_CACHE_TOKEN)
        #[arg(long, conflicts_with = "token_file")]
        token: Option<String>,
        /// Read the AOS provisioning token from this file instead of passing --token on the command line
        #[arg(long, conflicts_with = "token", value_name = "PATH")]
        token_file: Option<PathBuf>,
        /// AOS cache view
        #[arg(long)]
        view: Option<String>,
        /// Basic auth username for generic HTTP caches
        #[arg(long)]
        http_user: Option<String>,
        /// Basic auth password for generic HTTP caches (persisted in plaintext; prefer AOS_HTTP_PASSWORD)
        #[arg(long)]
        http_password: Option<String>,
        /// Arbitrary HTTP header (repeatable, replaces the stored list)
        #[arg(long)]
        header: Vec<String>,
        /// AWS region
        #[arg(long)]
        s3_region: Option<String>,
        /// AWS credentials profile name
        #[arg(long)]
        s3_profile: Option<String>,
        /// Custom S3-compatible endpoint (MinIO, B2, etc.)
        #[arg(long)]
        s3_endpoint: Option<String>,
        /// Path to SSH private key
        #[arg(long)]
        ssh_key: Option<String>,
        /// SSH password (persisted in plaintext; prefer --ssh-ask-pass or AOS_SSH_PASSWORD)
        #[arg(long)]
        ssh_password: Option<String>,
        /// Always prompt for the SSH password interactively
        #[arg(long)]
        ssh_ask_pass: bool,
        /// Remove a stored setting (repeatable)
        #[arg(long, value_name = "FIELD", value_enum)]
        unset: Vec<UploadConfigField>,
        /// Registry to operate on
        #[arg(long)]
        registry: Option<String>,
    },
}

/// A `[registry.upload_auth]` field name accepted by
/// `apr origin config --unset`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum UploadConfigField {
    /// The stored default upload destinations.
    UploadUrls,
    /// The AOS provisioning token.
    Token,
    /// The AOS cache view.
    View,
    /// The HTTP basic-auth username.
    HttpUser,
    /// The HTTP basic-auth password.
    HttpPassword,
    /// The stored extra HTTP headers.
    Headers,
    /// The AWS region.
    S3Region,
    /// The AWS credentials profile name.
    S3Profile,
    /// The custom S3-compatible endpoint.
    S3Endpoint,
    /// The SSH private key path.
    SshKey,
    /// The SSH password.
    SshPassword,
    /// The interactive SSH password prompt flag.
    SshAskPass,
}

/// Authentication flags for registry static-cache uploads.
#[derive(Debug, Clone, Args, Default)]
pub struct CacheUploadAuthArgs {
    /// Select the exact Hub metadata origin for registry publication uploads
    #[arg(long, requires = "hub_registry")]
    pub hub_origin: Option<String>,
    /// Select the Hub registry owning the frozen Git/image publication
    #[arg(long, requires = "hub_origin")]
    pub hub_registry: Option<String>,
    /// Read an explicit direct-provider origin/CIDR/public-CA policy
    #[arg(long, value_name = "FILE")]
    pub direct_provider_policy: Option<PathBuf>,
    /// Resume or create this owner-private direct retry journal
    #[arg(long, hide = true, value_name = "FILE")]
    pub direct_upload_journal: Option<PathBuf>,
    /// AOS provisioning token (AOS_CACHE_TOKEN or AOS_TOKEN env)
    #[arg(long, env = "AOS_CACHE_TOKEN", hide_env_values = true)]
    pub token: Option<String>,
    /// AOS cache view (default: "default", AOS_VIEW env)
    #[arg(long, env = "AOS_VIEW")]
    pub view: Option<String>,
    /// Basic auth username for generic HTTP caches
    #[arg(long)]
    pub http_user: Option<String>,
    /// Basic auth password (AOS_HTTP_PASSWORD env)
    #[arg(long, env = "AOS_HTTP_PASSWORD", hide_env_values = true)]
    pub http_password: Option<String>,
    /// Arbitrary HTTP header (repeatable, e.g. "Authorization: Bearer ...")
    #[arg(long)]
    pub header: Vec<String>,
    /// AWS region
    #[arg(long, env = "AWS_REGION")]
    pub s3_region: Option<String>,
    /// AWS credentials profile name
    #[arg(long)]
    pub s3_profile: Option<String>,
    /// Custom S3-compatible endpoint (MinIO, B2, R2, etc.)
    #[arg(long, env = "S3_ENDPOINT")]
    pub s3_endpoint: Option<String>,
    /// Path to SSH private key
    #[arg(long)]
    pub ssh_key: Option<String>,
    /// SSH password (AOS_SSH_PASSWORD env)
    #[arg(long, env = "AOS_SSH_PASSWORD", hide_env_values = true)]
    pub ssh_password: Option<String>,
    /// Prompt for SSH password interactively
    #[arg(long)]
    pub ssh_ask_pass: bool,
}

impl CacheUploadAuthArgs {
    /// Convert these CLI flags into backend [`aos_nix_cache::AuthOptions`],
    /// without any configuration-file defaults.
    ///
    /// Equivalent to [`Self::auth_options_with_config`] with `None`.
    pub fn auth_options(&self) -> aos_nix_cache::AuthOptions {
        self.auth_options_with_config(None)
    }

    /// Convert these CLI flags into backend [`aos_nix_cache::AuthOptions`],
    /// layered over optional `[registry.upload_auth]` config defaults.
    ///
    /// Config values (when present) seed the result; any flag the user set on
    /// the command line (or via its env binding) overrides the corresponding
    /// config value. `ssh_ask_pass` is OR-ed, and the cache view falls back to
    /// `"default"` when neither source sets it.
    pub fn auth_options_with_config(
        &self,
        config: Option<&RegistryUploadAuthConfig>,
    ) -> aos_nix_cache::AuthOptions {
        let mut auth =
            config
                .map(upload_auth_options)
                .unwrap_or_else(|| aos_nix_cache::AuthOptions {
                    view: "default".to_string(),
                    ..aos_nix_cache::AuthOptions::default()
                });

        if let Some(origin) = &self.hub_origin {
            auth.hub_origin = Some(origin.clone());
        }
        if let Some(registry) = &self.hub_registry {
            auth.hub_registry = Some(registry.clone());
        }
        #[cfg(unix)]
        {
            if let Some(policy) = &self.direct_provider_policy {
                auth.direct_upload.provider_policy = Some(policy.clone());
            }
            if let Some(journal) = &self.direct_upload_journal {
                auth.direct_upload.journal = Some(journal.clone());
            }
        }
        let resolved_token = self
            .token
            .clone()
            .or_else(|| std::env::var("AOS_TOKEN").ok().filter(|v| !v.is_empty()));
        if let Some(token) = resolved_token {
            auth.token = Some(token);
        }
        if let Some(view) = &self.view {
            auth.view = view.clone();
        }
        if let Some(http_user) = &self.http_user {
            auth.http_user = Some(http_user.clone());
        }
        if let Some(http_password) = &self.http_password {
            auth.http_password = Some(http_password.clone());
        }
        if !self.header.is_empty() {
            auth.headers = self.header.clone();
        }
        if let Some(s3_region) = &self.s3_region {
            auth.s3_region = Some(s3_region.clone());
        }
        if let Some(s3_profile) = &self.s3_profile {
            auth.s3_profile = Some(s3_profile.clone());
        }
        if let Some(s3_endpoint) = &self.s3_endpoint {
            auth.s3_endpoint = Some(s3_endpoint.clone());
        }
        if let Some(ssh_key) = &self.ssh_key {
            auth.ssh_key = Some(ssh_key.clone());
        }
        if let Some(ssh_password) = &self.ssh_password {
            auth.ssh_password = Some(ssh_password.clone());
        }
        auth.ssh_ask_pass = auth.ssh_ask_pass || self.ssh_ask_pass;
        if auth.view.is_empty() {
            auth.view = "default".to_string();
        }

        auth
    }
}

/// Convert these config defaults into backend [`aos_nix_cache::AuthOptions`],
/// substituting the `"default"` view when none is configured.
fn upload_auth_options(config: &RegistryUploadAuthConfig) -> aos_nix_cache::AuthOptions {
    aos_nix_cache::AuthOptions {
        #[cfg(unix)]
        direct_upload: aos_hub_client::DirectUploadOptions {
            journal: config.direct_upload_journal.clone(),
            provider_policy: config.direct_provider_policy.clone(),
            ..aos_hub_client::DirectUploadOptions::default()
        },
        hub_origin: config.hub_origin.clone(),
        hub_registry: config.hub_registry.clone(),
        token: config.token.clone(),
        view: config.view.clone().unwrap_or_else(|| "default".to_string()),
        http_user: config.http_user.clone(),
        http_password: config.http_password.clone(),
        headers: config.headers.clone(),
        s3_region: config.s3_region.clone(),
        s3_profile: config.s3_profile.clone(),
        s3_endpoint: config.s3_endpoint.clone(),
        ssh_key: config.ssh_key.clone(),
        ssh_password: config.ssh_password.clone(),
        ssh_ask_pass: config.ssh_ask_pass,
    }
}
