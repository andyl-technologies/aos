//! Cloudflare deployment orchestration — provision, deploy, and initialise a
//! Worker deployment of this hub's wasm sibling (`aos-hub-worker`).
//!
//! The native binary is both the hub *server* and the *installer* for its
//! Cloudflare counterpart: `wasm32-unknown-unknown` in the Workers runtime
//! cannot spawn `wrangler`, read operator credentials, or touch the filesystem,
//! so the install/maintenance tooling is necessarily native and the compiled
//! Worker (`shim.mjs` + `index.wasm`) is a **payload it ships**, not something it
//! runs in-process. This module shells out to a bundled `wrangler` (located via
//! [`Assets::from_env`], packaged by the `aos-hub-cloudflare` Nix
//! wrapper) for the **provider-specific** part of a deployment:
//!
//! 1. **provision** — create the R2 bucket and KV namespace (the relational
//!    system of record is the `HubDb` Durable Object's SQLite),
//! 2. **deploy** — render a [`wrangler.toml`](render_wrangler_toml) over the
//!    bundled wasm dist and `wrangler deploy` it,
//! 3. **secrets** — `wrangler secret put` the runtime secrets.
//!
//! Schema migration runs **inside `HubDb`** on first use (no external step). The
//! root admin is bootstrapped over a seal-gated `HubDb` endpoint via
//! [`bootstrap_root_remote`] (driven by `worker install` / `worker
//! bootstrap-root`), so there is still no unauthenticated init path.
//!
//! The generated config has no `[build]` command — it deploys the *prebuilt*
//! hermetic dist rather than re-running `worker-build` on the operator's
//! machine:
//!
//! ```toml
//! name = "aos-hub"
//! main = "shim.mjs"
//! compatibility_date = "2024-09-23"
//! compatibility_flags = ["nodejs_compat"]
//!
//! [vars]
//! HUB_EXTERNAL_URL = "https://reg.example.com"
//!
//! [placement]
//! mode = "off"
//!
//! [[r2_buckets]]
//! binding = "REGISTRY_BUCKET"
//! bucket_name = "aos-registry-surfaces"
//!
//! [[kv_namespaces]]
//! binding = "SESSIONS"
//! id = "…"
//!
//! [triggers]
//! crons = ["*/15 * * * *"]
//! ```
//!
//! Operator Cloudflare credentials are **not** handled here: `wrangler` reads
//! `CLOUDFLARE_API_TOKEN` (or an OAuth login) from the inherited environment, so
//! the installer passes the operator's auth through transparently.
//!
//! ## Validation boundary
//!
//! The pure pieces — argv construction, TOML rendering, `wrangler … list --json`
//! id parsing, secret generation — are unit-tested in this module. The live
//! `wrangler` invocations (provision and deploy) require a real Cloudflare
//! account and are validated operator-side (see `DEPLOY.md`), exactly like the
//! Worker runtime tests that need a workerd host.

use std::path::{Path, PathBuf};
use std::process::Stdio;

use anyhow::{bail, Context, Result};
use tokio::process::Command;

/// The R2 binding name — must match the Worker's bindings.
const R2_BINDING: &str = aos_hub_model::binding::DEPLOYMENT_R2_ATTACHMENT;
/// The KV binding name — must match the Worker's bindings.
const KV_BINDING: &str = "SESSIONS";
/// The Workers compatibility date the dist is built and tested against.
const COMPAT_DATE: &str = "2024-09-23";
/// The Cron cadence that drives the indexer's `scheduled` handler.
const INDEXER_CRON: &str = "*/15 * * * *";
/// CPU budget for maintenance and Queue invocations that verify full surfaces.
const WORKER_CPU_LIMIT_MS: u32 = 300_000;
/// Default subrequest budget matching the standard Cloudflare Workers Paid plan
/// ceiling (higher Enterprise limits can be configured explicitly).
const WORKER_SUBREQUEST_LIMIT: u32 = 1_000;
/// Default DNS-over-HTTPS JSON endpoint for domain verification probes.
pub const DEFAULT_DNS_JSON_ENDPOINT: &str = "https://dns.google/resolve";
/// Default Worker request sharding mode (`"off"`, `"read"`, or `"on"`).
pub const DEFAULT_REQUEST_SHARDING: &str = "on";
/// Maximum delivery retries before a `JOBS` queue message moves to its DLQ.
pub const WORKER_QUEUE_MAX_RETRIES: u32 = 5;
/// Message retention period in seconds for the `JOBS` queue (4 days = 345,600s).
///
/// Strictly below the 14-day `worker_job_executions` DB deduplication window
/// (`DEFAULT_OPERATIONAL_RETENTION_SECS = 1_209_600`) so pruned completion rows
/// can never be re-executed by a late queue redelivery.
pub const WORKER_QUEUE_MESSAGE_RETENTION_SECS: u64 = 345_600;

/// Derives the deterministic dead-letter queue name for a Cloudflare Queue.
#[must_use]
pub fn queue_dlq_name(queue: &str) -> String {
    format!("{queue}-dlq")
}

/// Derives the deterministic Cloudflare KV namespace title for a hybrid
/// acceptance registry binding when the operator did not pre-supply an ID.
#[must_use]
pub fn hybrid_acceptance_kv_title(worker_name: &str, binding: &str) -> String {
    format!("{worker_name}-{binding}")
}

/// The bundled deployment assets resolved from the wrapper environment.
///
/// The `aos-hub-cloudflare` Nix wrapper sets `AOS_HUB_WORKER_DIST` (the
/// directory holding `shim.mjs` + `index.wasm`) and `AOS_HUB_WRANGLER` (the
/// `wrangler` launcher). A lean (non-wrapped) build leaves them unset, and the
/// `cloudflare` commands fail with guidance to use the wrapped package.
pub struct Assets {
    /// Directory containing the prebuilt `shim.mjs` and `index.wasm` for hybrid deployments.
    pub dist_dir: PathBuf,
    /// Optional directory containing the prebuilt `worker_only` `shim.mjs` and `index.wasm`.
    /// When `None`, `worker_only` deployments fall back to `dist_dir`.
    pub worker_only_dist_dir: Option<PathBuf>,
    /// The static-asset directory (`dist_dir/assets`) Cloudflare serves from its
    /// CDN edge via the `[assets]` binding, or `None` when the dist predates the
    /// static-asset bundle (then `/_assets/*` falls back to the Worker handlers).
    pub assets_dir: Option<PathBuf>,
    /// The `wrangler` launcher argv (a single store path, or a multi-word
    /// launcher such as `nix run .#miniflare -- wrangler`).
    pub wrangler: Vec<String>,
}

impl Assets {
    /// Resolves the bundled wasm dist and `wrangler` launcher from the wrapper
    /// environment (`AOS_HUB_WORKER_DIST`, optional `AOS_HUB_WORKER_ONLY_DIST`,
    /// `AOS_HUB_WRANGLER`).
    ///
    /// # Errors
    ///
    /// Returns an error if either environment variable is unset/empty (the build
    /// was not packaged with the worker artifact — use the
    /// `aos-hub-cloudflare` package), or if `shim.mjs`/`index.wasm` is
    /// missing from the dist directory.
    pub fn from_env() -> Result<Assets> {
        let dist = non_empty_env("AOS_HUB_WORKER_DIST").context(
            "AOS_HUB_WORKER_DIST is not set — this build was not packaged with the worker \
             artifact; install and run the `aos-hub-cloudflare` package",
        )?;
        let wrangler = non_empty_env("AOS_HUB_WRANGLER").context(
            "AOS_HUB_WRANGLER is not set — install and run the \
             `aos-hub-cloudflare` package",
        )?;
        let dist_dir = PathBuf::from(dist);
        for f in ["shim.mjs", "index.wasm"] {
            let p = dist_dir.join(f);
            if !p.exists() {
                bail!("worker dist is missing {f} at {}", p.display());
            }
        }
        let worker_only_dist_dir = match non_empty_env("AOS_HUB_WORKER_ONLY_DIST") {
            Some(dir) => {
                let path = PathBuf::from(dir);
                for f in ["shim.mjs", "index.wasm"] {
                    let p = path.join(f);
                    if !p.exists() {
                        bail!("worker-only dist is missing {f} at {}", p.display());
                    }
                }
                Some(path)
            }
            None => None,
        };
        let assets_path = dist_dir.join("assets");
        let assets_dir = assets_path.is_dir().then_some(assets_path);
        let wrangler = wrangler.split_whitespace().map(str::to_string).collect();
        Ok(Assets {
            dist_dir,
            worker_only_dist_dir,
            assets_dir,
            wrangler,
        })
    }
}

/// Reads an environment variable, treating an empty value as absent.
fn non_empty_env(key: &str) -> Option<String> {
    std::env::var(key).ok().filter(|v| !v.is_empty())
}

/// Three account-unique Cloudflare rate-limit namespace identifiers.
///
/// Cloudflare shares counters between bindings that reuse a namespace ID, even
/// when those bindings belong to different Workers. Keeping these identifiers
/// in the deployment configuration prevents staging and production installs
/// from influencing each other's request budgets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RateLimitNamespaces {
    burst5: String,
    burst10: String,
    browse120: String,
}

impl Default for RateLimitNamespaces {
    fn default() -> Self {
        Self {
            burst5: "1001".to_string(),
            burst10: "1002".to_string(),
            browse120: "1003".to_string(),
        }
    }
}

impl RateLimitNamespaces {
    /// Derives the three namespace IDs immediately above `base`.
    ///
    /// A base of `1000` preserves the original production IDs `1001` through
    /// `1003`; staging can use another account-unique range such as `2000`.
    ///
    /// # Errors
    ///
    /// Returns an error when `base` is zero or does not leave room for all
    /// three positive 32-bit namespace identifiers.
    pub fn from_base(base: u32) -> Result<Self> {
        anyhow::ensure!(base > 0, "rate-limit namespace base must be positive");
        let id = |offset| {
            base.checked_add(offset)
                .map(|value| value.to_string())
                .context("rate-limit namespace base is too large")
        };
        Ok(Self {
            burst5: id(1)?,
            burst10: id(2)?,
            browse120: id(3)?,
        })
    }
}

/// The fully-resolved inputs for rendering a deployment `wrangler.toml`.
#[derive(Clone)]
pub struct DeployConfig {
    /// The Worker name (`name` in `wrangler.toml`).
    pub name: String,
    /// The R2 bucket name.
    pub bucket: String,
    /// The provisioned KV namespace id.
    pub kv_id: String,
    /// The deferred-jobs Queue name.
    pub queue: String,
    /// Account-unique rate-limit namespaces for this Worker installation.
    pub rate_limit_namespaces: RateLimitNamespaces,
    /// Exact HTTPS endpoint of an optional repository-owned native egress router.
    /// `None` uses Cloudflare's Worker Fetch transport directly.
    pub egress_gateway_url: Option<String>,
    /// The required canonical public origin baked into `HUB_EXTERNAL_URL`.
    ///
    /// It is the origin the hub emits about itself (the `{url}/{slug}`
    /// push URL in setup snippets, the OIDC `redirect_uri` base, the WebAuthn
    /// relying-party ID, browse links). The `worker` CLI leaves it empty by
    /// default and relies on the request-origin fallback.
    pub external_url: String,
    /// Immutable source/build identity exposed by the deployed Worker.
    pub deployment_id: Option<String>,
    /// Independent, fail-closed OCI capability rollout policy.
    pub container_rollout: aos_hub_service::container_rollout::ContainerRollout,
    /// Stable named Durable Object instance containing the Hub database.
    pub database_instance: String,
    /// The magic-link email relay endpoint (`HUB_EMAIL_API_URL` `[vars]`).
    pub email_relay_url: Option<String>,
    /// The verified sender address for Cloudflare Email Service. When `Some`, the
    /// config emits a `[[send_email]]` binding named `EMAIL` (`remote = true`)
    /// plus a `HUB_EMAIL_FROM` `[vars]` entry, so the Worker delivers
    /// transactional email through the Email Service. `None` emits neither — a
    /// deploy without Email Service set up is unchanged, the binding appears only
    /// once the operator has onboarded their sender domain.
    pub email_from: Option<String>,
    /// Custom domains to bind the Worker to (e.g. `aos.example.com`), each
    /// emitted as its own `custom_domain` route so Cloudflare sends that hostname
    /// to this Worker. This list is the Worker's **complete** managed custom-domain
    /// set: `wrangler deploy` reconciles the live routes to exactly these, so a
    /// partial list would drop the omitted ones — list every domain the Worker
    /// should serve. Every domain's zone must be on the same Cloudflare account.
    /// Bind the hub's own domain plus typed endpoint domains
    /// it dispatches by `Host`.
    ///
    /// **Empty preserves, it does not unbind.** When empty, the generated config
    /// emits no `[[routes]]` block at all, and per Cloudflare's contract a deploy
    /// with no route keys leaves the Worker's existing custom domains untouched
    /// (route management is then out-of-band) — it does *not* revert the Worker to
    /// `*.workers.dev`-only. A routine code redeploy therefore needs no domains.
    pub custom_domains: Vec<String>,
    /// Bare DNS hostnames served through Layer-7 delivery (`HUB_LAYER7_DELIVERY_HOSTS`).
    pub layer7_delivery_hosts: Vec<String>,
    /// Optional non-secret manifest mapping secret version refs (`HUB_SECRET_VERSION_MANIFEST`).
    pub secret_version_manifest: Option<String>,
    /// Optional Ed25519 public key verifying `HUB_ROUTE_PUBLICATION_MANIFEST`
    /// (`HUB_ROUTE_PUBLICATION_PUBLIC_KEY`).
    pub route_publication_public_key: Option<String>,
    /// Optional JSON document of registry cache public keys (`HUB_REGISTRY_CACHE_PUBLIC_KEYS`).
    pub registry_cache_public_keys: Option<String>,
    /// Request sharding mode (`"on"`, `"read"`, or `"off"`) emitted as `HUB_REQUEST_SHARDING`.
    pub request_sharding: String,
    /// DNS-over-HTTPS JSON endpoint emitted as `HUB_DNS_JSON_ENDPOINT`.
    pub dns_json_endpoint: String,
    /// Whether to emit an `[assets]` directory binding so Cloudflare serves the
    /// staged `/_assets/*` files from its CDN edge (bypassing the Worker). Set
    /// from [`Assets::assets_dir`] at deploy time; `false` for a dist without the
    /// static-asset bundle, in which case `/_assets/*` is served by the Worker.
    pub serve_assets: bool,
    /// Whether to enable Workers Observability (persistent, queryable Workers
    /// Logs plus per-invocation metrics) via an `[observability]` block. On by
    /// default so production errors — including handler `500`s, which the Worker
    /// bridges from `tracing` to the console — are queryable after the fact.
    pub observability: bool,
    /// Fraction of invocations (`0.0`–`1.0`) sampled into Workers Logs when
    /// [`observability`](Self::observability) is on. `1.0` logs every request
    /// (best for debugging); lower it to control log volume/cost at scale.
    pub head_sampling_rate: f64,
    /// Whether to set the top-level `logpush = true` so the Worker's logs are
    /// pushed to a configured Logpush destination (a Cloudflare account-level
    /// Logpush job to R2/S3/HTTP). Independent of [`observability`](Self::observability).
    pub logpush: bool,
}

/// Secret-free managed R2 configuration for the hybrid direct-upload broker.
#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridDirectUploadDeployConfig {
    /// Expected deployment identity matching `HUB_DEPLOYMENT_ID`.
    pub deployment_id: String,
    /// Stable R2 bucket namespace identifier.
    pub bucket_namespace: String,
    /// 32-hex Cloudflare account ID.
    pub account_id: String,
    /// R2 bucket name matching the deployment binding.
    pub bucket_name: String,
    /// Scoped R2 credential identifier.
    pub credential_id: String,
    /// Monotonic credential generation counter.
    pub credential_generation: u64,
    /// External secret-version reference.
    pub secret_version_ref: String,
    /// Checksum algorithm (`"sha256"`).
    pub checksum_algorithm: String,
    /// Private stage policy identifier.
    pub private_policy_id: String,
    /// Bounded UTC clock uncertainty in seconds (`1..30`).
    #[serde(default = "default_clock_uncertainty_seconds")]
    pub clock_uncertainty_seconds: u64,
    /// Optional upper bound on accepted direct-upload object size in bytes
    /// (`1..=MAX_DIRECT_OBJECT_BYTES`). When omitted, Native defers to the
    /// Worker's configured `HUB_DIRECT_UPLOAD_MAX_OBJECT_BYTES` (default 5 GiB).
    #[serde(default)]
    pub maximum_object_bytes: Option<u64>,
    /// Optional canonical HTTPS S3 endpoint origin override (`https://host[:port]`).
    ///
    /// Defaults to `https://<account_id>.r2.cloudflarestorage.com` when omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3_endpoint_origin: Option<String>,
}

const fn default_clock_uncertainty_seconds() -> u64 {
    2
}

const MAX_DIRECT_UPLOAD_PROFILE_BYTES: usize = 64 * 1024;

impl HybridDirectUploadDeployConfig {
    /// Loads managed R2 direct-upload coordinates from a bounded JSON file.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be read, is not an ordinary file,
    /// exceeds the 64 KiB bound, or contains invalid JSON.
    pub fn from_file(path: &Path) -> Result<Self> {
        use std::io::Read as _;

        let file = std::fs::File::open(path)
            .with_context(|| format!("reading direct upload profile at {}", path.display()))?;
        anyhow::ensure!(
            file.metadata()
                .with_context(|| format!("inspecting direct upload profile at {}", path.display()))?
                .is_file(),
            "direct upload profile at {} must be an ordinary file",
            path.display()
        );
        let mut raw = Vec::new();
        file.take(MAX_DIRECT_UPLOAD_PROFILE_BYTES as u64 + 1)
            .read_to_end(&mut raw)
            .with_context(|| format!("reading direct upload profile at {}", path.display()))?;
        anyhow::ensure!(
            raw.len() <= MAX_DIRECT_UPLOAD_PROFILE_BYTES,
            "direct upload profile at {} exceeds 64 KiB bound",
            path.display()
        );
        serde_json::from_slice(&raw)
            .with_context(|| format!("parsing direct upload profile at {}", path.display()))
    }

    /// Validates all secret-free coordinates against the paired deployment ID.
    ///
    /// # Errors
    ///
    /// Returns an error if any coordinate, algorithm, clock uncertainty, or
    /// optional object-size bound is malformed or disagrees with `deployment_id`.
    pub fn validate_profile(&self, deployment_id: &str) -> Result<()> {
        use aos_hub_db::direct_upload::{MAX_DIRECT_OBJECT_BYTES, valid_direct_identity};

        anyhow::ensure!(
            valid_direct_identity(&self.deployment_id) && self.deployment_id == deployment_id,
            "direct upload profile deployment_id must match hybrid deployment_id"
        );
        for (label, value) in [
            ("bucket_namespace", &self.bucket_namespace),
            ("bucket_name", &self.bucket_name),
            ("credential_id", &self.credential_id),
            ("secret_version_ref", &self.secret_version_ref),
            ("private_policy_id", &self.private_policy_id),
        ] {
            anyhow::ensure!(
                valid_direct_identity(value),
                "direct upload profile {label} is invalid"
            );
        }
        anyhow::ensure!(
            (1..=i64::MAX as u64).contains(&self.credential_generation),
            "direct upload profile credential_generation must be positive"
        );
        anyhow::ensure!(
            self.account_id.len() == 32
                && self
                    .account_id
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
            "direct upload profile account_id must be 32 lowercase hex chars"
        );
        let _ = self.checksum_algorithm_kind()?;
        anyhow::ensure!(
            (1..30).contains(&self.clock_uncertainty_seconds),
            "direct upload clock_uncertainty_seconds must be in 1..30"
        );
        if let Some(maximum_object_bytes) = self.maximum_object_bytes {
            anyhow::ensure!(
                (1..=MAX_DIRECT_OBJECT_BYTES).contains(&maximum_object_bytes),
                "direct upload maximum_object_bytes must be within 1..={MAX_DIRECT_OBJECT_BYTES}"
            );
        }
        if let Some(origin) = &self.s3_endpoint_origin {
            let parsed = url::Url::parse(origin)
                .context("direct upload s3_endpoint_origin must be a valid HTTPS origin")?;
            anyhow::ensure!(
                parsed.scheme() == "https"
                    && parsed.host_str().is_some()
                    && parsed.path() == "/"
                    && parsed.username().is_empty()
                    && parsed.password().is_none()
                    && parsed.query().is_none()
                    && parsed.fragment().is_none()
                    && parsed.origin().ascii_serialization() == *origin,
                "direct upload s3_endpoint_origin must be a canonical https:// origin"
            );
        }
        Ok(())
    }

    /// Parses the configured UploadPart checksum algorithm.
    ///
    /// # Errors
    ///
    /// Returns an error if `checksum_algorithm` is not `"sha256"`.
    pub fn checksum_algorithm_kind(
        &self,
    ) -> Result<aos_hub_db::direct_upload::DirectChecksumAlgorithm> {
        match self.checksum_algorithm.as_str() {
            "sha256" => Ok(aos_hub_db::direct_upload::DirectChecksumAlgorithm::Sha256),
            _ => bail!("direct upload checksum_algorithm must be sha256"),
        }
    }

    /// Derives the canonical private-stage policy commitment for this profile.
    ///
    /// # Errors
    ///
    /// Returns an error if `private_policy_id` or `bucket_namespace` is invalid.
    pub fn private_stage_policy(
        &self,
    ) -> Result<aos_hub_db::direct_upload::DirectPrivateStagePolicyRef> {
        let policy_digest = aos_hub_db::direct_upload::direct_private_stage_policy_commitment(
            &self.private_policy_id,
            &self.bucket_namespace,
        )?;
        Ok(aos_hub_db::direct_upload::DirectPrivateStagePolicyRef {
            policy_id: self.private_policy_id.clone(),
            policy_digest,
            namespace: self.bucket_namespace.clone(),
        })
    }

    /// Derives the bounded-UTC clock policy commitment for this profile.
    ///
    /// # Errors
    ///
    /// Returns an error if `clock_uncertainty_seconds` is out of range (`1..30`).
    pub fn clock_policy_commitment(&self) -> Result<String> {
        let clock_policy = aos_hub_db::direct_upload::DirectClockPolicy {
            version: 1,
            mode: aos_hub_db::direct_upload::DirectClockPolicyMode::BoundedUtc,
            uncertainty_seconds: aos_hub_db::direct_upload::WireInteger::new(
                self.clock_uncertainty_seconds,
            ),
        };
        clock_policy.commitment()
    }

    fn validate(&self, deployment_id: &str, bucket: &str) -> Result<()> {
        self.validate_profile(deployment_id)?;
        anyhow::ensure!(
            self.bucket_name == bucket,
            "direct upload profile bucket_name must match hybrid bucket"
        );
        Ok(())
    }

    fn render_variables(&self) -> Result<String> {
        let policy = self.private_stage_policy()?;
        let mut rendered = format!(
            "HUB_DIRECT_UPLOAD_MANAGED_R2 = \"true\"\n\
             HUB_DIRECT_UPLOAD_R2_BUCKET_NAMESPACE = {}\n\
             HUB_DIRECT_UPLOAD_R2_ACCOUNT_ID = {}\n\
             HUB_DIRECT_UPLOAD_R2_BUCKET_NAME = {}\n\
             HUB_DIRECT_UPLOAD_R2_CREDENTIAL_ID = {}\n\
             HUB_DIRECT_UPLOAD_R2_CREDENTIAL_GENERATION = {}\n\
             HUB_DIRECT_UPLOAD_R2_SECRET_VERSION_REF = {}\n\
             HUB_DIRECT_UPLOAD_R2_CHECKSUM = {}\n\
             HUB_DIRECT_UPLOAD_R2_PRIVATE_POLICY_ID = {}\n\
             HUB_DIRECT_UPLOAD_R2_PRIVATE_POLICY_DIGEST = {}\n\
             HUB_DIRECT_UPLOAD_CLOCK_UNCERTAINTY_SECONDS = {}\n",
            toml_string(&self.bucket_namespace),
            toml_string(&self.account_id),
            toml_string(&self.bucket_name),
            toml_string(&self.credential_id),
            toml_string(&self.credential_generation.to_string()),
            toml_string(&self.secret_version_ref),
            toml_string(&self.checksum_algorithm),
            toml_string(&policy.policy_id),
            toml_string(&policy.policy_digest),
            toml_string(&self.clock_uncertainty_seconds.to_string()),
        );
        if let Some(maximum_object_bytes) = self.maximum_object_bytes {
            rendered.push_str(&format!(
                "HUB_DIRECT_UPLOAD_MAX_OBJECT_BYTES = {}\n",
                toml_string(&maximum_object_bytes.to_string()),
            ));
        }
        Ok(rendered)
    }
}

/// Separate bulk and metadata verification queues for direct uploads.
#[derive(Clone, Debug)]
pub struct HybridDirectUploadQueueConfig {
    /// Dedicated bulk content verification queue name.
    pub bulk: String,
    /// Dedicated semantic metadata verification queue name.
    pub metadata: String,
    /// Maximum simultaneously verified objects per Worker isolate.
    pub maximum_parallel_objects: u32,
    /// Delivery policy for the bulk queue consumer.
    pub bulk_delivery_policy: aos_hub_db::direct_upload::DirectQueueDeliveryPolicy,
    /// Delivery policy for the metadata queue consumer.
    pub metadata_delivery_policy: aos_hub_db::direct_upload::DirectQueueDeliveryPolicy,
}

impl HybridDirectUploadQueueConfig {
    fn validate(&self) -> Result<()> {
        anyhow::ensure!(
            !self.bulk.is_empty() && !self.metadata.is_empty() && self.bulk != self.metadata,
            "direct upload bulk and metadata queues must be non-empty and distinct"
        );
        anyhow::ensure!(
            (2..=32).contains(&self.maximum_parallel_objects),
            "direct upload maximum_parallel_objects must be between 2 and 32"
        );
        Ok(())
    }

    fn render_bindings(&self) -> Result<String> {
        let bulk_inv = self
            .bulk_delivery_policy
            .maximum_concurrent_invocations
            .as_ref()
            .map(|v| v.get())
            .unwrap_or(1);
        let meta_inv = self
            .metadata_delivery_policy
            .maximum_concurrent_invocations
            .as_ref()
            .map(|v| v.get())
            .unwrap_or(1);
        Ok(format!(
            "\n[[queues.producers]]\n\
             binding = \"HUB_DIRECT_VERIFY_BULK\"\n\
             queue = {bulk}\n\
             \n[[queues.producers]]\n\
             binding = \"HUB_DIRECT_VERIFY_METADATA\"\n\
             queue = {meta}\n\
             \n[[queues.consumers]]\n\
             queue = {bulk}\n\
             max_batch_size = {bulk_batch}\n\
             max_concurrency = {bulk_inv}\n\
             max_retries = {max_retries}\n\
             dead_letter_queue = {bulk_dlq}\n\
             \n[[queues.consumers]]\n\
             queue = {meta}\n\
             max_batch_size = {meta_batch}\n\
             max_concurrency = {meta_inv}\n\
             max_retries = {max_retries}\n\
             dead_letter_queue = {meta_dlq}\n",
            bulk = toml_string(&self.bulk),
            meta = toml_string(&self.metadata),
            bulk_batch = self.bulk_delivery_policy.maximum_batch_size.get(),
            meta_batch = self.metadata_delivery_policy.maximum_batch_size.get(),
            max_retries = WORKER_QUEUE_MAX_RETRIES,
            bulk_dlq = toml_string(&queue_dlq_name(&self.bulk)),
            meta_dlq = toml_string(&queue_dlq_name(&self.metadata)),
        ))
    }
}

/// Owner-private secret files applied during hybrid Worker deployment.
#[derive(Clone, Debug, Default)]
pub struct HybridDeploySecretFiles {
    /// Path to `HUB_HYBRID_INGRESS_KEY`.
    pub hybrid_ingress_key_file: Option<PathBuf>,
    /// Path to `HUB_STORAGE_WORK_KEY`.
    pub storage_work_key_file: Option<PathBuf>,
    /// Path to `HUB_DIRECT_UPLOAD_GUARD_KEY`.
    pub direct_upload_guard_key_file: Option<PathBuf>,
    /// Path to `HUB_DIRECT_UPLOAD_JOURNAL_KEY`.
    pub direct_upload_journal_key_file: Option<PathBuf>,
    /// Path to `HUB_DIRECT_UPLOAD_R2_ACCESS_KEY_ID`.
    pub direct_upload_access_key_id_file: Option<PathBuf>,
    /// Path to `HUB_DIRECT_UPLOAD_R2_SECRET_ACCESS_KEY`.
    pub direct_upload_secret_access_key_file: Option<PathBuf>,
}

const DIRECT_UPLOAD_BINDING: &str = "\n[[durable_objects.bindings]]\n\
name = \"HYBRID_DIRECT_UPLOAD\"\n\
class_name = \"HybridDirectUpload\"\n\
\n[[migrations]]\n\
tag = \"hybrid-direct-upload-v1\"\n\
new_sqlite_classes = [\"HybridDirectUpload\"]\n";

/// Additional hybrid Worker edge settings rendered alongside [`HybridDeployConfig`].
///
/// Kept as a separate struct with defaults so callers that construct
/// [`HybridDeployConfig`] directly inherit production-safe observability
/// while CLI and operator callers can supply Layer-7 hosts, custom rate-limit
/// namespace ranges, and logpush/sampling overrides.
#[derive(Clone, Debug)]
pub struct HybridDeployExtras {
    /// Account-unique rate-limit namespaces (reserved for compatibility).
    pub rate_limit_namespaces: RateLimitNamespaces,
    /// Bare DNS hostnames served through Layer-7 delivery (`HUB_LAYER7_DELIVERY_HOSTS`).
    pub layer7_delivery_hosts: Vec<String>,
    /// Whether to emit the `[observability]` block.
    pub observability: bool,
    /// Fraction of invocations (`0.0`–`1.0`) sampled into Workers Logs.
    pub head_sampling_rate: f64,
    /// Whether to emit top-level `logpush = true`.
    pub logpush: bool,
}

impl Default for HybridDeployExtras {
    fn default() -> Self {
        Self {
            rate_limit_namespaces: RateLimitNamespaces::default(),
            layer7_delivery_hosts: Vec::new(),
            observability: true,
            head_sampling_rate: 1.0,
            logpush: false,
        }
    }
}

/// The Worker edge profile paired with one Native PostgreSQL Hub.
///
/// Native owns SQL authority and sessions. Optional direct uploads use
/// managed R2 bindings and dedicated bulk/metadata verification queues.
#[derive(Clone, Debug)]
pub struct HybridDeployConfig {
    /// Public Cloudflare Worker name.
    pub name: String,
    /// R2 bucket attached as the storage executor's deployment binding.
    pub bucket: String,
    /// Identity shared with the paired Native origin.
    pub deployment_id: String,
    /// Canonical public HTTPS origin served by this Worker.
    pub external_url: String,
    /// Private HTTPS origin of the Native Hub.
    pub native_origin_url: String,
    /// Complete set of Cloudflare custom domains managed by this deployment.
    pub custom_domains: Vec<String>,
    /// Whether the staged artifact includes the static asset bundle.
    pub serve_assets: bool,
    /// Optional managed R2 direct-upload coordinates; signing secrets are separate.
    pub direct_upload: Option<HybridDirectUploadDeployConfig>,
    /// Optional separate bounded verification queues for direct uploads.
    pub direct_upload_queues: Option<HybridDirectUploadQueueConfig>,
}

/// Provisions selected hybrid resources, uploads secrets, and deploys the
/// prebuilt hybrid Worker artifact.
///
/// # Errors
///
/// Returns an error if rendering `wrangler.toml`, staging the dist directory,
/// reading secret files, or invoking `wrangler` fails.
pub async fn deploy_hybrid(
    assets: &Assets,
    cfg: &HybridDeployConfig,
    secret_files: &HybridDeploySecretFiles,
    mode: DeployMode,
) -> Result<()> {
    deploy_hybrid_with_extras(
        assets,
        cfg,
        &HybridDeployExtras::default(),
        secret_files,
        mode,
    )
    .await
}

/// Provisions selected hybrid resources with explicit extras and deploys the
/// prebuilt hybrid Worker artifact.
///
/// # Errors
///
/// Returns an error if rendering `wrangler.toml`, staging the dist directory,
/// reading secret files, or invoking `wrangler` fails.
pub async fn deploy_hybrid_with_extras(
    assets: &Assets,
    cfg: &HybridDeployConfig,
    extras: &HybridDeployExtras,
    secret_files: &HybridDeploySecretFiles,
    mode: DeployMode,
) -> Result<()> {
    if matches!(mode, DeployMode::Install) {
        run_wrangler_tolerant(
            assets,
            &["r2".into(), "bucket".into(), "create".into(), cfg.bucket.clone()],
            "r2 bucket",
        )
        .await;
        if let Some(queues) = &cfg.direct_upload_queues {
            for name in [
                queues.bulk.clone(),
                queue_dlq_name(&queues.bulk),
                queues.metadata.clone(),
                queue_dlq_name(&queues.metadata),
            ] {
                run_wrangler_tolerant(
                    assets,
                    &["queues".into(), "create".into(), name],
                    "queue",
                )
                .await;
            }
        }
    }

    let rendered = render_hybrid_wrangler_toml_with_extras(cfg, extras)?;
    let stage = tempfile::tempdir().context("creating hybrid deploy staging directory")?;
    copy_dir_all(&assets.dist_dir, stage.path()).await?;
    let config_path = stage.path().join("wrangler.toml");
    tokio::fs::write(&config_path, rendered)
        .await
        .context("writing hybrid wrangler.toml")?;

    let config_arg = config_path.display().to_string();
    run_wrangler(
        assets,
        &["deploy".into(), "--config".into(), config_arg],
        None,
        None,
    )
    .await?;

    let secret_pairs = [
        ("HUB_HYBRID_INGRESS_KEY", &secret_files.hybrid_ingress_key_file),
        ("HUB_STORAGE_WORK_KEY", &secret_files.storage_work_key_file),
        (
            "HUB_DIRECT_UPLOAD_GUARD_KEY",
            &secret_files.direct_upload_guard_key_file,
        ),
        (
            "HUB_DIRECT_UPLOAD_JOURNAL_KEY",
            &secret_files.direct_upload_journal_key_file,
        ),
        (
            "HUB_DIRECT_UPLOAD_R2_ACCESS_KEY_ID",
            &secret_files.direct_upload_access_key_id_file,
        ),
        (
            "HUB_DIRECT_UPLOAD_R2_SECRET_ACCESS_KEY",
            &secret_files.direct_upload_secret_access_key_file,
        ),
    ];
    for (name, path) in secret_pairs {
        if let Some(path) = path {
            let raw = crate::auth::seal::read_secret_file(path)
                .with_context(|| format!("reading secret {name} at {}", path.display()))?;
            let value = String::from_utf8(raw)
                .with_context(|| format!("secret {name} must be UTF-8"))?;
            put_secret(assets, name, value.trim_end_matches(['\r', '\n']), &config_path).await?;
        }
    }
    Ok(())
}

/// Renders a hybrid Worker profile without Worker-only stateful bindings.
///
/// # Errors
///
/// Returns an error for missing identity, malformed HTTPS origins, or a loop
/// that would proxy public traffic back into the same Worker.
pub fn render_hybrid_wrangler_toml(cfg: &HybridDeployConfig) -> Result<String> {
    render_hybrid_wrangler_toml_with_extras(cfg, &HybridDeployExtras::default())
}

/// Renders a hybrid Worker profile with explicit edge extras.
///
/// # Errors
///
/// Returns an error for missing identity, malformed HTTPS origins, a proxy loop
/// into the same Worker, invalid sampling rate, or invalid direct-upload
/// bindings.
pub fn render_hybrid_wrangler_toml_with_extras(
    cfg: &HybridDeployConfig,
    extras: &HybridDeployExtras,
) -> Result<String> {
    anyhow::ensure!(
        !cfg.name.is_empty() && !cfg.bucket.is_empty(),
        "hybrid Worker name and R2 bucket are required"
    );
    anyhow::ensure!(
        !cfg.deployment_id.is_empty()
            && cfg.deployment_id.len() <= 128
            && cfg
                .deployment_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')),
        "hybrid deployment ID is invalid"
    );
    let public = url::Url::parse(&cfg.external_url).context("parsing hybrid public origin")?;
    let native = url::Url::parse(&cfg.native_origin_url).context("parsing hybrid Native origin")?;
    for (label, origin) in [("public", &public), ("Native", &native)] {
        anyhow::ensure!(
            origin.scheme() == "https"
                && origin.path() == "/"
                && origin.query().is_none()
                && origin.fragment().is_none()
                && origin.username().is_empty()
                && origin.password().is_none(),
            "hybrid {label} URL must be an exact HTTPS origin"
        );
    }
    anyhow::ensure!(
        public.origin() != native.origin(),
        "hybrid Native origin must differ from the public Worker origin"
    );
    anyhow::ensure!(
        extras.head_sampling_rate.is_finite() && (0.0..=1.0).contains(&extras.head_sampling_rate),
        "hybrid head_sampling_rate must be within 0.0..=1.0"
    );
    for host in &extras.layer7_delivery_hosts {
        anyhow::ensure!(
            !host.trim().is_empty() && !host.contains(','),
            "HUB_LAYER7_DELIVERY_HOSTS entries must be non-empty bare DNS hostnames"
        );
    }

    let routes = cfg
        .custom_domains
        .iter()
        .map(|domain| {
            format!(
                "[[routes]]\npattern = {}\ncustom_domain = true\n\n",
                toml_string(domain)
            )
        })
        .collect::<String>();
    let assets = if cfg.serve_assets {
        "[assets]\ndirectory = \"./assets\"\nhtml_handling = \"none\"\n\n"
    } else {
        ""
    };

    let (mut direct_variables, mut direct_bindings) = match &cfg.direct_upload {
        Some(profile) => {
            profile.validate(&cfg.deployment_id, &cfg.bucket)?;
            (profile.render_variables()?, DIRECT_UPLOAD_BINDING.to_string())
        }
        None => (String::new(), String::new()),
    };
    if let Some(queues) = &cfg.direct_upload_queues {
        anyhow::ensure!(
            cfg.direct_upload.is_some(),
            "direct upload queues require a managed direct-upload profile"
        );
        queues.validate()?;
        direct_variables.push_str(&format!(
            "HUB_DIRECT_UPLOAD_PUBLIC_ORIGIN = {}\n\
             HUB_DIRECT_VERIFY_BULK_NAME = {}\n\
             HUB_DIRECT_VERIFY_METADATA_NAME = {}\n\
             HUB_DIRECT_VERIFY_MAX_PARALLEL_OBJECTS = {}\n",
            toml_string(&public.origin().ascii_serialization()),
            toml_string(&queues.bulk),
            toml_string(&queues.metadata),
            toml_string(&queues.maximum_parallel_objects.to_string()),
        ));
        direct_bindings.push_str(&queues.render_bindings()?);
    } else if cfg.direct_upload.is_some() {
        anyhow::bail!("direct upload requires separate bounded verification queues");
    }

    let mut extra_vars = String::new();
    if !extras.layer7_delivery_hosts.is_empty() {
        let joined = extras.layer7_delivery_hosts.join(",");
        extra_vars.push_str(&format!(
            "HUB_LAYER7_DELIVERY_HOSTS = {}\n",
            toml_string(&joined)
        ));
    }

    let logpush = if extras.logpush {
        "logpush = true\n"
    } else {
        ""
    };
    let observability = render_observability(extras.observability, extras.head_sampling_rate);

    Ok(format!(
        "# Generated hybrid AOS Hub Worker profile.\n\
         name = {name}\n\
         main = \"shim.mjs\"\n\
         compatibility_date = \"{compat}\"\n\
         compatibility_flags = [\"nodejs_compat\", \"enable_request_signal\"]\n\
         {logpush}\
         \n[vars]\n\
         HUB_TOPOLOGY = \"hybrid\"\n\
         HUB_DEPLOYMENT_ID = {deployment_id}\n\
         HUB_EXTERNAL_URL = {external_url}\n\
         HUB_HYBRID_ORIGIN_URL = {native_origin_url}\n\
         {extra_vars}\
         {direct_variables}\
         \n[limits]\n\
         cpu_ms = {cpu_limit_ms}\n\
         subrequests = {subrequest_limit}\n\
         \n{assets}{routes}[placement]\n\
         mode = \"off\"\n\
         \n[[r2_buckets]]\n\
         binding = \"{r2_binding}\"\n\
         bucket_name = {bucket}\n\
         \n[[durable_objects.bindings]]\n\
         name = \"HYBRID_OBJECT_GUARD\"\n\
         class_name = \"HybridObjectGuard\"\n\
         \n[[durable_objects.bindings]]\n\
         name = \"HYBRID_BINDING_STATE\"\n\
         class_name = \"HybridBindingState\"\n\
         \n[[migrations]]\n\
         tag = \"hybrid-object-guard-v1\"\n\
         new_sqlite_classes = [\"HybridObjectGuard\"]\n\
         \n[[migrations]]\n\
         tag = \"hybrid-binding-state-v1\"\n\
         new_sqlite_classes = [\"HybridBindingState\"]\n\
         {direct_bindings}\
         {observability}",
        name = toml_string(&cfg.name),
        compat = COMPAT_DATE,
        deployment_id = toml_string(&cfg.deployment_id),
        external_url = toml_string(&cfg.external_url),
        native_origin_url = toml_string(&cfg.native_origin_url),
        cpu_limit_ms = WORKER_CPU_LIMIT_MS,
        subrequest_limit = WORKER_SUBREQUEST_LIMIT,
        r2_binding = R2_BINDING,
        bucket = toml_string(&cfg.bucket),
    ))
}

fn render_ratelimits(namespaces: &RateLimitNamespaces) -> String {
    format!(
        "\n[[ratelimits]]\n\
         name = \"RL_BURST5\"\n\
         namespace_id = {burst5}\n\
         [ratelimits.simple]\n\
         limit = 5\n\
         period = 60\n\
         \n[[ratelimits]]\n\
         name = \"RL_BURST10\"\n\
         namespace_id = {burst10}\n\
         [ratelimits.simple]\n\
         limit = 10\n\
         period = 60\n\
         \n[[ratelimits]]\n\
         name = \"RL_BROWSE120\"\n\
         namespace_id = {browse120}\n\
         [ratelimits.simple]\n\
         limit = 120\n\
         period = 60\n",
        burst5 = toml_string(&namespaces.burst5),
        burst10 = toml_string(&namespaces.burst10),
        browse120 = toml_string(&namespaces.browse120),
    )
}

fn render_observability(enabled: bool, head_sampling_rate: f64) -> String {
    if enabled {
        let rate = if head_sampling_rate.fract() == 0.0 {
            format!("{head_sampling_rate:.1}")
        } else {
            format!("{head_sampling_rate}")
        };
        format!("\n[observability]\nenabled = true\nhead_sampling_rate = {rate}\n")
    } else {
        String::new()
    }
}

/// Renders the deployment `wrangler.toml` over the prebuilt wasm dist.
///
/// `main` is `shim.mjs` (relative to the config's directory, where the dist is
/// staged). There is intentionally **no** `[build]` command — the hermetic dist
/// is deployed as-is rather than rebuilt on the operator's machine. The
/// non-secret configuration (required `HUB_EXTERNAL_URL`; optional egress-router
/// URL and email relay/sender) is baked into `[vars]`; secrets are applied separately with
/// [`secret_put_args`]. When [`DeployConfig::email_from`] is set, a
/// `[[send_email]]` binding named `EMAIL` (`remote = true`) is emitted so the
/// Worker can deliver through Cloudflare Email Service.
///
/// `HUB_EXTERNAL_URL` is always an exact HTTPS origin. Deployment validation
/// rejects an empty or path-bearing value before rendering.
#[must_use]
pub fn render_wrangler_toml(cfg: &DeployConfig) -> String {
    let mut vars = String::from("[vars]\n");
    let dns_endpoint = if cfg.dns_json_endpoint.is_empty() {
        DEFAULT_DNS_JSON_ENDPOINT
    } else {
        cfg.dns_json_endpoint.as_str()
    };
    vars.push_str(&format!(
        "HUB_DNS_JSON_ENDPOINT = {}\n",
        toml_string(dns_endpoint)
    ));
    if let Some(url) = &cfg.egress_gateway_url {
        vars.push_str(&format!("HUB_EGRESS_GATEWAY_URL = {}\n", toml_string(url)));
    }
    vars.push_str(&format!(
        "HUB_EXTERNAL_URL = {}\n",
        toml_string(&cfg.external_url)
    ));
    if let Some(deployment_id) = &cfg.deployment_id {
        vars.push_str(&format!(
            "HUB_DEPLOYMENT_ID = {}\n",
            toml_string(deployment_id)
        ));
    }
    vars.push_str(&format!(
        "HUB_DATABASE_INSTANCE = {}\n",
        toml_string(&cfg.database_instance)
    ));
    // The execution classes are stateless with respect to relational data:
    // they run the shared service by issuing short transactions to HubDb. An
    // operator may temporarily change this to `read` or `off` for a staged
    // rollback without migrating or reconciling any database rows.
    vars.push_str("HUB_TOPOLOGY = \"worker_only\"\n");
    let request_sharding = if cfg.request_sharding.is_empty() {
        DEFAULT_REQUEST_SHARDING
    } else {
        cfg.request_sharding.as_str()
    };
    vars.push_str(&format!(
        "HUB_REQUEST_SHARDING = {}\n",
        toml_string(request_sharding)
    ));
    vars.push_str(&format!(
        "HUB_OCI_PULL_ENABLED = \"{}\"\nHUB_OCI_PUSH_ENABLED = \"{}\"\nHUB_OCI_VERIFIED_PUBLICATION_ENABLED = \"{}\"\nHUB_OCI_ADMINISTRATION_ENABLED = \"{}\"\nHUB_OCI_GC_ENABLED = \"{}\"\n",
        cfg.container_rollout.pull,
        cfg.container_rollout.push,
        cfg.container_rollout.verified_publication,
        cfg.container_rollout.administration,
        cfg.container_rollout.garbage_collection,
    ));
    if !cfg.layer7_delivery_hosts.is_empty() {
        let joined = cfg.layer7_delivery_hosts.join(",");
        vars.push_str(&format!(
            "HUB_LAYER7_DELIVERY_HOSTS = {}\n",
            toml_string(&joined)
        ));
    }
    if let Some(manifest) = &cfg.secret_version_manifest {
        vars.push_str(&format!(
            "HUB_SECRET_VERSION_MANIFEST = {}\n",
            toml_string(manifest)
        ));
    }
    if let Some(public_key) = &cfg.route_publication_public_key {
        vars.push_str(&format!(
            "HUB_ROUTE_PUBLICATION_PUBLIC_KEY = {}\n",
            toml_string(public_key)
        ));
    }
    if let Some(cache_keys) = &cfg.registry_cache_public_keys {
        vars.push_str(&format!(
            "HUB_REGISTRY_CACHE_PUBLIC_KEYS = {}\n",
            toml_string(cache_keys)
        ));
    }
    if let Some(relay) = &cfg.email_relay_url {
        vars.push_str(&format!("HUB_EMAIL_API_URL = {}\n", toml_string(relay)));
    }
    if let Some(from) = &cfg.email_from {
        vars.push_str(&format!("HUB_EMAIL_FROM = {}\n", toml_string(from)));
    }
    // The Cloudflare Email Service binding: present only when a verified sender
    // is configured, so a deploy without Email Service onboarded is unchanged.
    let send_email = if cfg.email_from.is_some() {
        "[[send_email]]\nname = \"EMAIL\"\nremote = true\n\n"
    } else {
        ""
    };
    // Each custom-domain route binds the Worker to one hostname (e.g.
    // aos.example.com); `wrangler deploy` provisions the domain (DNS record +
    // cert) when the zone is on the account. Multiple routes let one Worker serve
    // the hub's own domain plus endpoint domains it
    // dispatches by Host. With none, NO routes block is emitted — which (per
    // Cloudflare's contract) leaves any already-bound custom domains untouched
    // rather than unbinding them, so a code-only redeploy is non-destructive.
    let routes: String = cfg
        .custom_domains
        .iter()
        .map(|domain| {
            format!(
                "[[routes]]\npattern = {}\ncustom_domain = true\n\n",
                toml_string(domain)
            )
        })
        .collect();
    // Serve the staged static files (`/_assets/*`) straight from Cloudflare's CDN
    // edge: a request matching a file under `./assets` is answered without
    // invoking the Worker. `html_handling = "none"` keeps the match literal (no
    // trailing-slash/index.html remapping), so every non-asset path — `/`, the
    // `/{slug}/-/…` browse routes, and the Connect RPCs — still falls through to
    // the Worker as before.
    let assets = if cfg.serve_assets {
        "[assets]\ndirectory = \"./assets\"\nhtml_handling = \"none\"\n\n"
    } else {
        ""
    };
    // `logpush` is a top-level boolean; emit it only when enabled so a default
    // deploy's config stays minimal.
    let logpush = if cfg.logpush { "logpush = true\n" } else { "" };
    // Workers Observability: persistent, queryable Workers Logs + per-invocation
    // metrics. `head_sampling_rate` is rendered with a decimal point so it is a
    // TOML float (wrangler's schema expects a number in 0.0–1.0).
    let observability = render_observability(cfg.observability, cfg.head_sampling_rate);
    let ratelimits = render_ratelimits(&cfg.rate_limit_namespaces);
    let dlq = queue_dlq_name(&cfg.queue);
    // `[placement] mode = "off"` is hardcoded, never surfaced as a setting: the
    // hub is read-heavy, so the Worker must run at the edge near each client
    // before forwarding to a resource-affine execution object or HubDb, not be
    // pinned by smart placement. Emitting it on every deploy reverts any
    // dashboard toggle to `smart`.
    format!(
        "# Generated by `aos-hub worker` — do not edit by hand.\n\
         name = {name}\n\
         main = \"shim.mjs\"\n\
         compatibility_date = \"{compat}\"\n\
         compatibility_flags = [\"nodejs_compat\"]\n\
         {logpush}\
         \n{vars}\n\
         [limits]\n\
         cpu_ms = {cpu_limit_ms}\n\
         subrequests = {subrequest_limit}\n\
         \n\
         {assets}\
         {routes}\
         {send_email}\
         [placement]\n\
         mode = \"off\"\n\
         \n\
         [[r2_buckets]]\n\
         binding = \"{r2b}\"\n\
         bucket_name = {bucket}\n\
         \n\
         [[kv_namespaces]]\n\
         binding = \"{kvb}\"\n\
         id = {kvid}\n\
         \n\
         [triggers]\n\
         crons = [\"{cron}\"]\n\
         \n\
         [[durable_objects.bindings]]\n\
         name = \"COORDINATOR\"\n\
         class_name = \"CoordinatorObject\"\n\
         \n\
         [[durable_objects.bindings]]\n\
         name = \"HUB_DB\"\n\
         class_name = \"HubDb\"\n\
         \n\
         [[durable_objects.bindings]]\n\
         name = \"HUB_CONTROL_SHARDS\"\n\
         class_name = \"HubControlShard\"\n\
         \n\
         [[durable_objects.bindings]]\n\
         name = \"HUB_TENANT_SHARDS\"\n\
         class_name = \"HubTenantShard\"\n\
         \n\
         [[durable_objects.bindings]]\n\
         name = \"HUB_REGISTRY_SHARDS\"\n\
         class_name = \"HubRegistryShard\"\n\
         \n\
         [[durable_objects.bindings]]\n\
         name = \"HUB_CACHE_SHARDS\"\n\
         class_name = \"HubCacheShard\"\n\
         \n\
         [[migrations]]\n\
         tag = \"production-base-v1\"\n\
         new_classes = [\"CoordinatorObject\", \"HubControlShard\", \"HubTenantShard\", \"HubRegistryShard\", \"HubCacheShard\"]\n\
         new_sqlite_classes = [\"HubDb\"]\n\
         {ratelimits}\
         \n\
         [[queues.producers]]\n\
         binding = \"JOBS\"\n\
         queue = {queue}\n\
         \n\
         [[queues.consumers]]\n\
         queue = {queue}\n\
         max_batch_size = 10\n\
         max_batch_timeout = 5\n\
         max_concurrency = 4\n\
         max_retries = {max_retries}\n\
         message_retention_period = {message_retention_period}\n\
         dead_letter_queue = {dlq}\n\
         {observability}",
        name = toml_string(&cfg.name),
        compat = COMPAT_DATE,
        cpu_limit_ms = WORKER_CPU_LIMIT_MS,
        subrequest_limit = WORKER_SUBREQUEST_LIMIT,
        logpush = logpush,
        assets = assets,
        routes = routes,
        send_email = send_email,
        r2b = R2_BINDING,
        bucket = toml_string(&cfg.bucket),
        kvb = KV_BINDING,
        kvid = toml_string(&cfg.kv_id),
        queue = toml_string(&cfg.queue),
        max_retries = WORKER_QUEUE_MAX_RETRIES,
        message_retention_period = WORKER_QUEUE_MESSAGE_RETENTION_SECS,
        dlq = toml_string(&dlq),
        cron = INDEXER_CRON,
        observability = observability,
    )
}

/// Renders a string as a TOML basic-string literal (quoted, with `"` and `\`
/// escaped).
fn toml_string(s: &str) -> String {
    let escaped = s.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

// ── wrangler argv builders (pure; unit-tested) ──────────────────────────────

/// `wrangler r2 bucket create <bucket>` — provision an R2 bucket.
#[must_use]
pub fn r2_create_args(bucket: &str) -> Vec<String> {
    vec!["r2".into(), "bucket".into(), "create".into(), bucket.into()]
}

/// `wrangler r2 bucket lifecycle list <bucket>`.
#[must_use]
pub fn r2_multipart_lifecycle_list_args(bucket: &str) -> Vec<String> {
    vec![
        "r2".into(),
        "bucket".into(),
        "lifecycle".into(),
        "list".into(),
        bucket.into(),
    ]
}

/// `wrangler r2 bucket lifecycle add` for bounded abandoned multipart cleanup.
#[must_use]
pub fn r2_multipart_lifecycle_add_args(bucket: &str, rule: &str) -> Vec<String> {
    vec![
        "r2".into(),
        "bucket".into(),
        "lifecycle".into(),
        "add".into(),
        bucket.into(),
        rule.into(),
        String::new(),
        "--abort-multipart-days".into(),
        "7".into(),
        "--force".into(),
    ]
}

/// Reports whether Wrangler listed an enabled all-prefix multipart abort bound.
#[must_use]
pub fn r2_lifecycle_has_bounded_multipart_abort(output: &str, maximum_days: u64) -> bool {
    output.split("\n\n").any(|rule| {
        let field = |name: &str| {
            rule.lines().find_map(|line| {
                let (key, value) = line.split_once(':')?;
                (key.trim() == name).then(|| value.trim())
            })
        };
        let Some(action) = field("action") else {
            return false;
        };
        let Some(age) = action.strip_prefix("Abort incomplete multipart uploads after ") else {
            return false;
        };
        let days = age
            .strip_suffix(" days")
            .or_else(|| age.strip_suffix(" day"))
            .and_then(|days| days.parse::<u64>().ok());
        field("enabled") == Some("Yes")
            && field("prefix") == Some("(all prefixes)")
            && days.is_some_and(|days| days <= maximum_days)
    })
}

/// `wrangler kv namespace create <title>` — provision a KV namespace.
#[must_use]
pub fn kv_create_args(title: &str) -> Vec<String> {
    vec![
        "kv".into(),
        "namespace".into(),
        "create".into(),
        title.into(),
    ]
}

/// `wrangler queues create <name>` — provision a deferred-jobs Queue.
#[must_use]
pub fn queue_create_args(name: &str) -> Vec<String> {
    vec!["queues".into(), "create".into(), name.into()]
}

/// `wrangler kv namespace list` — list KV namespaces as JSON (for id discovery).
///
/// `kv namespace list` emits a JSON array by default; passing `--json` is
/// rejected as an unknown flag, so this relies on that default output shape.
#[must_use]
pub fn kv_list_args() -> Vec<String> {
    vec!["kv".into(), "namespace".into(), "list".into()]
}

/// `wrangler secret put <name> --config <path>` — set a Worker secret (the value
/// is supplied on stdin).
#[must_use]
pub fn secret_put_args(name: &str, config: &Path) -> Vec<String> {
    vec![
        "secret".into(),
        "put".into(),
        name.into(),
        "--config".into(),
        config.display().to_string(),
    ]
}

/// `wrangler secret delete <name> --config <path>` — removes an obsolete
/// Worker secret. Wrangler 4.20 asks for confirmation, which the deployer
/// supplies on stdin.
#[must_use]
pub fn secret_delete_args(name: &str, config: &Path) -> Vec<String> {
    vec![
        "secret".into(),
        "delete".into(),
        name.into(),
        "--config".into(),
        config.display().to_string(),
    ]
}

/// `wrangler secret list --config <path>` — list the names of the secrets
/// already attached to the Worker.
///
/// Used to make redeploys idempotent: a secret that already exists is preserved
/// rather than re-minted (see [`deploy`]).
#[must_use]
pub fn secret_list_args(config: &Path) -> Vec<String> {
    vec![
        "secret".into(),
        "list".into(),
        "--config".into(),
        config.display().to_string(),
    ]
}

/// `wrangler deploy --config <path>` — deploy the staged dist.
#[must_use]
pub fn deploy_args(config: &Path) -> Vec<String> {
    vec![
        "deploy".into(),
        "--config".into(),
        config.display().to_string(),
    ]
}

// ── id parsing from `wrangler … list` JSON (pure; unit-tested) ──────────────

/// Extracts the namespace id for `title` from `wrangler kv namespace list`
/// output.
///
/// # Errors
///
/// Returns an error if the JSON cannot be parsed, has an unexpected shape, or
/// contains no namespace whose `title` matches `title`.
pub fn parse_kv_id(list_json: &str, title: &str) -> Result<String> {
    let v: serde_json::Value =
        serde_json::from_str(list_json).context("parsing `wrangler kv namespace list` output")?;
    let arr = json_array(&v).context("unexpected `wrangler kv namespace list` JSON shape")?;
    for ns in arr {
        if ns.get("title").and_then(serde_json::Value::as_str) == Some(title)
            && let Some(id) = ns.get("id").and_then(serde_json::Value::as_str) {
                return Ok(id.to_string());
            }
    }
    bail!("KV namespace titled {title:?} not found in `wrangler kv namespace list` output");
}

/// Extracts the secret names from `wrangler secret list` output.
///
/// Accepts either a bare array (`[{ "name": …, "type": … }]`) or a
/// `{ "result": [...] }` envelope, and tolerates a non-JSON progress prelude
/// printed before the payload by skipping to the first `[`/`{`. A Worker with no
/// secrets yields an empty list.
///
/// # Errors
///
/// Returns an error if the JSON cannot be parsed or has an unexpected shape.
pub fn parse_secret_names(list_json: &str) -> Result<Vec<String>> {
    let start = list_json.find(['[', '{']).unwrap_or(0);
    let v: serde_json::Value = serde_json::from_str(&list_json[start..])
        .context("parsing `wrangler secret list` output")?;
    let arr = json_array(&v).context("unexpected `wrangler secret list` JSON shape")?;
    Ok(arr
        .iter()
        .filter_map(|s| s.get("name").and_then(serde_json::Value::as_str))
        .map(str::to_string)
        .collect())
}

/// Returns the top-level array of a `wrangler … list` response, accepting either
/// a bare array or a `{ "result": [...] }` envelope.
fn json_array(v: &serde_json::Value) -> Option<&Vec<serde_json::Value>> {
    v.as_array()
        .or_else(|| v.get("result").and_then(serde_json::Value::as_array))
}

/// Generates a random secret as a lowercase hex string of `bytes` bytes.
///
/// Used to mint `HUB_JWT_SECRET` / `HUB_SEAL_KEY` when the operator does not
/// supply them. A 32-byte value yields the 64 hex chars the seal key parses as a
/// raw AES-256 key.
///
/// # Errors
///
/// Returns an error if the OS CSPRNG cannot supply random bytes.
pub fn generate_hex_secret(bytes: usize) -> Result<String> {
    aos_crypto::nonce::try_random_hex(bytes).map_err(Into::into)
}

/// Creates the instance root admin by POSTing to a deployed worker's seal-gated
/// `HubDb` bootstrap endpoint (`POST {base}/_admin/bootstrap-root`), returning
/// the new user id.
///
/// The worker runs the shared
/// [`bootstrap_root`](aos_hub_db::db::Database::bootstrap_root) over the
/// `HubDb` colocated SQLite. `seal` must equal the deployment's `HUB_SEAL_KEY`.
/// Maximum response body size accepted from a seal-gated Worker admin endpoint (1 MiB).
const MAX_ADMIN_RESPONSE_BYTES: u64 = 1024 * 1024;
/// Maximum integer Unix timestamp in milliseconds representable without loss in JS `Number`.
const MAX_SAFE_JS_TIMESTAMP_MS: u64 = (1_u64 << 53) - 1;
/// Connect timeout for seal-gated Worker admin requests.
const ADMIN_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
/// Total request timeout for seal-gated Worker admin requests.
const ADMIN_REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Builds an HTTP client for seal-gated Worker admin endpoints.
///
/// Redirects are disabled so the `x-hub-seal` header is never forwarded to
/// another origin, and explicit connect/request timeouts bound hung peers.
fn admin_http_client() -> Result<reqwest::Client> {
    aos_http::client::build_client(
        &aos_http::client::HttpClientConfig::default()
            .with_connect_timeout(ADMIN_CONNECT_TIMEOUT)
            .with_timeout(Some(ADMIN_REQUEST_TIMEOUT))
            .with_redirect_policy(aos_http::client::RedirectPolicy::None),
    )
    .context("building Worker admin HTTP client")
}

/// Idempotent — re-running resets the root password.
///
/// # Errors
///
/// Returns an error if the request fails, the endpoint rejects the seal (`403`)
/// or otherwise responds non-success, or the body is not `{ "user_id": <n> }`.
pub async fn bootstrap_root_remote(
    base: &str,
    seal: &str,
    email: &str,
    password: &str,
) -> Result<i64> {
    let url = format!("{}/_admin/bootstrap-root", base.trim_end_matches('/'));
    let resp = admin_http_client()?
        .post(&url)
        .header("x-hub-seal", seal)
        .json(&serde_json::json!({ "email": email, "password": password }))
        .send()
        .await
        .with_context(|| format!("POST {url}"))?;
    let status = resp.status();
    let body = crate::fetch::read_text_capped(
        resp,
        MAX_ADMIN_RESPONSE_BYTES,
        "bootstrap-root response",
    )
    .await
    .context("reading bootstrap-root response")?;
    if !status.is_success() {
        bail!("bootstrap-root failed ({status}): {body}");
    }
    serde_json::from_str::<serde_json::Value>(&body)
        .ok()
        .as_ref()
        .and_then(|v| v.get("user_id"))
        .and_then(serde_json::Value::as_i64)
        .ok_or_else(|| anyhow::anyhow!("bootstrap-root response missing user_id: {body}"))
}

/// Captures a Cloudflare SQLite Durable Object recovery bookmark.
///
/// The request is sent directly to the seal-gated HubDb endpoint. Omitting
/// `timestamp_ms` captures the current state; supplying it requests the nearest
/// retained point in time.
///
/// # Errors
///
/// Returns an error when the request fails, the seal or timestamp is rejected,
/// or the Worker does not return the closed recovery-bookmark schema.
pub async fn recovery_bookmark_remote(
    base: &str,
    seal: &str,
    timestamp_ms: Option<u64>,
) -> Result<serde_json::Value> {
    if timestamp_ms.is_some_and(|timestamp| timestamp > MAX_SAFE_JS_TIMESTAMP_MS) {
        bail!("HubDb recovery timestamp exceeds the safe JavaScript integer range");
    }
    let url = format!("{}/_admin/recovery/bookmark", base.trim_end_matches('/'));
    let response = admin_http_client()?
        .post(&url)
        .header("x-hub-seal", seal)
        .json(&serde_json::json!({ "timestamp_ms": timestamp_ms }))
        .send()
        .await
        .with_context(|| format!("POST {url}"))?;
    let value = parse_recovery_response(response, "aos.hub.worker-recovery-bookmark/v1").await?;
    let returned_timestamp = value
        .get("requested_timestamp_ms")
        .and_then(serde_json::Value::as_u64);
    if returned_timestamp != timestamp_ms {
        bail!("HubDb recovery response changed the requested timestamp");
    }
    Ok(value)
}

/// Schedules a confirmed Cloudflare SQLite Durable Object recovery.
///
/// Cloudflare applies the restore when the Durable Object next starts a new
/// session. The response includes the provider-issued undo bookmark that must
/// be retained before restarting the object.
///
/// # Errors
///
/// Returns an error when the request fails, confirmation differs from the live
/// deployment, the bookmark is rejected, or the response schema is invalid.
pub async fn schedule_recovery_restore_remote(
    base: &str,
    seal: &str,
    bookmark: &str,
    confirm_database_instance: &str,
    confirm_deployment_id: &str,
) -> Result<serde_json::Value> {
    let url = format!("{}/_admin/recovery/restore", base.trim_end_matches('/'));
    let response = admin_http_client()?
        .post(&url)
        .header("x-hub-seal", seal)
        .json(&serde_json::json!({
            "bookmark": bookmark,
            "confirm_database_instance": confirm_database_instance,
            "confirm_deployment_id": confirm_deployment_id,
        }))
        .send()
        .await
        .with_context(|| format!("POST {url}"))?;
    let value = parse_recovery_response(response, "aos.hub.worker-recovery-restore/v1").await?;
    require_recovery_match(&value, "database_instance", confirm_database_instance)?;
    require_recovery_match(&value, "deployment_id", confirm_deployment_id)?;
    require_recovery_match(&value, "restore_bookmark", bookmark)?;
    Ok(value)
}

async fn parse_recovery_response(
    response: reqwest::Response,
    expected_schema: &str,
) -> Result<serde_json::Value> {
    let status = response.status();
    let body = crate::fetch::read_text_capped(
        response,
        MAX_ADMIN_RESPONSE_BYTES,
        "HubDb recovery response",
    )
    .await
    .context("reading HubDb recovery response")?;
    if !status.is_success() {
        bail!("HubDb recovery request failed ({status}): {body}");
    }
    let value: serde_json::Value =
        serde_json::from_str(&body).context("decoding HubDb recovery response")?;
    validate_recovery_response(&value, expected_schema)?;
    Ok(value)
}

fn validate_recovery_response(value: &serde_json::Value, expected_schema: &str) -> Result<()> {
    let object = value
        .as_object()
        .context("HubDb recovery response is not a JSON object")?;
    let expected_fields: &[&str] = match expected_schema {
        "aos.hub.worker-recovery-bookmark/v1" => &[
            "schema_version",
            "database_instance",
            "deployment_id",
            "bookmark",
            "requested_timestamp_ms",
            "captured_at_ms",
        ],
        "aos.hub.worker-recovery-restore/v1" => &[
            "schema_version",
            "database_instance",
            "deployment_id",
            "restore_bookmark",
            "undo_bookmark",
            "restart_required",
        ],
        _ => bail!("unsupported HubDb recovery response schema"),
    };
    if object.len() != expected_fields.len()
        || object
            .keys()
            .any(|field| !expected_fields.contains(&field.as_str()))
    {
        bail!("HubDb recovery response does not match the closed schema");
    }
    if value
        .get("schema_version")
        .and_then(serde_json::Value::as_str)
        != Some(expected_schema)
    {
        bail!("HubDb recovery response has an unexpected schema");
    }
    for field in ["database_instance", "deployment_id"] {
        require_recovery_string(value, field)?;
    }
    match expected_schema {
        "aos.hub.worker-recovery-bookmark/v1" => {
            require_recovery_string(value, "bookmark")?;
            match value.get("requested_timestamp_ms") {
                Some(serde_json::Value::Null) => {}
                Some(serde_json::Value::Number(timestamp))
                    if timestamp
                        .as_u64()
                        .is_some_and(|ms| ms <= MAX_SAFE_JS_TIMESTAMP_MS) => {}
                _ => bail!("HubDb recovery bookmark response has an invalid requested time"),
            }
            if value
                .get("captured_at_ms")
                .and_then(serde_json::Value::as_u64)
                .is_none()
            {
                bail!("HubDb recovery bookmark response lacks a capture time");
            }
        }
        "aos.hub.worker-recovery-restore/v1" => {
            require_recovery_string(value, "restore_bookmark")?;
            require_recovery_string(value, "undo_bookmark")?;
            if value
                .get("restart_required")
                .and_then(serde_json::Value::as_bool)
                != Some(true)
            {
                bail!("HubDb recovery restore response lacks the restart requirement");
            }
        }
        _ => unreachable!("expected schema was checked above"),
    }
    Ok(())
}

fn require_recovery_string<'a>(value: &'a serde_json::Value, field: &str) -> Result<&'a str> {
    value
        .get(field)
        .and_then(serde_json::Value::as_str)
        .filter(|value| !value.is_empty())
        .with_context(|| format!("HubDb recovery response lacks non-empty {field}"))
}

fn require_recovery_match(value: &serde_json::Value, field: &str, expected: &str) -> Result<()> {
    if require_recovery_string(value, field)? != expected {
        bail!("HubDb recovery response changed confirmed {field}");
    }
    Ok(())
}

// ── live orchestration (operator-validated) ─────────────────────────────────

/// Runs the bundled `wrangler` with `args`, optionally piping `stdin`, and
/// returns captured stdout.
///
/// `cwd` sets the working directory (used so a relative `main = "shim.mjs"`
/// resolves against the staged dist). `wrangler` inherits the operator's
/// `CLOUDFLARE_API_TOKEN`/OAuth from the environment.
///
/// # Errors
///
/// Returns an error if the process cannot be spawned, the stdin pipe cannot be
/// written, or `wrangler` exits non-zero (the captured stderr is included).
/// Maximum wall-clock duration allowed for one non-interactive `wrangler` command.
const WRANGLER_COMMAND_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);

/// Grace period between `SIGTERM` and `SIGKILL` when a `wrangler` command times out.
const WRANGLER_KILL_GRACE: std::time::Duration = std::time::Duration::from_secs(5);

async fn run_wrangler(
    assets: &Assets,
    args: &[String],
    stdin: Option<&str>,
    cwd: Option<&Path>,
) -> Result<String> {
    let (program, prefix) = assets
        .wrangler
        .split_first()
        .context("AOS_HUB_WRANGLER resolved to an empty launcher")?;
    let mut cmd = Command::new(program);
    cmd.args(prefix).args(args);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }

    let limits = aos_proc::CommandLimits::new()
        .timeout(WRANGLER_COMMAND_TIMEOUT)
        .kill_grace(WRANGLER_KILL_GRACE)
        .optional_stdin(stdin.map(str::as_bytes));
    let output = aos_proc::run_bounded_async(cmd, &limits)
        .await
        .with_context(|| format!("running `{program} {}`", args.join(" ")))?;
    if !output.status.success() {
        // Wrangler can print structured provider failures to stdout instead of
        // stderr; include both so the real cause is not swallowed.
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let detail = [stderr.trim(), stdout.trim()]
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" | ");
        bail!(
            "`wrangler {}` failed ({}): {detail}",
            args.join(" "),
            output.status,
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Runs `wrangler`, tolerating failure (used for idempotent provisioning where a
/// resource that already exists is not an error). Logs the swallowed stderr.
async fn run_wrangler_tolerant(assets: &Assets, args: &[String], what: &str) {
    if let Err(err) = run_wrangler(assets, args, None, None).await {
        tracing::info!(error = %format!("{err:#}"), "{what} (continuing; likely already exists)");
    }
}

/// Idempotently creates a Cloudflare KV namespace titled `title` and resolves its ID.
///
/// # Errors
///
/// Returns an error if listing KV namespaces fails or `title` cannot be found.
pub(crate) async fn ensure_kv_namespace(assets: &Assets, title: &str) -> Result<String> {
    run_wrangler_tolerant(assets, &kv_create_args(title), "kv namespace create").await;
    let kv_list = run_wrangler(assets, &kv_list_args(), None, None).await?;
    parse_kv_id(&kv_list, title)
}

/// Runs `wrangler` with the parent's stdio **inherited** (no capture), for
/// interactive flows such as the OAuth browser login that print a URL and wait
/// on a local callback.
///
/// # Errors
///
/// Returns an error if the process cannot be spawned or exits non-zero.
async fn run_wrangler_interactive(assets: &Assets, args: &[String]) -> Result<()> {
    let (program, prefix) = assets
        .wrangler
        .split_first()
        .context("AOS_HUB_WRANGLER resolved to an empty launcher")?;
    let status = Command::new(program)
        .args(prefix)
        .args(args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
        .await
        .with_context(|| format!("spawning `{program} {}`", args.join(" ")))?;
    if !status.success() {
        bail!("`wrangler {}` failed ({status})", args.join(" "));
    }
    Ok(())
}

/// Cloudflare's interactive **OAuth browser login** (`wrangler login`).
///
/// An alternative to the `CLOUDFLARE_API_TOKEN` environment variable: it opens
/// the operator's browser to authorize, then stores the OAuth credentials that
/// deploy calls pick up automatically. The callback runs on a
/// localhost port of the *host running this command*, so over SSH to a remote
/// builder it needs a forwarded port (see `DEPLOY.md`).
///
/// # Errors
///
/// Returns an error if `wrangler login` fails.
pub async fn login(assets: &Assets) -> Result<()> {
    run_wrangler_interactive(assets, &["login".to_string()]).await
}

/// Clears Cloudflare's stored OAuth credentials (`wrangler logout`).
///
/// # Errors
///
/// Returns an error if `wrangler logout` fails.
pub async fn logout(assets: &Assets) -> Result<()> {
    run_wrangler_interactive(assets, &["logout".to_string()]).await
}

/// Shows the current Cloudflare authentication — token or OAuth, and the account
/// (`wrangler whoami`).
///
/// # Errors
///
/// Returns an error if `wrangler whoami` fails.
pub async fn whoami(assets: &Assets) -> Result<()> {
    run_wrangler_interactive(assets, &["whoami".to_string()]).await
}

/// The runtime secrets to apply to the Worker.
///
/// An explicit `jwt_secret`/`seal_key` is always pushed (an intentional
/// rotation). When `None`, [`deploy`] preserves the value already on the Worker
/// and mints a fresh one only on a first deploy where the secret is absent. The
/// others are optional features.
pub struct Secrets {
    /// `HUB_JWT_SECRET` — HS256 JWT signing key. `None` = preserve-or-mint.
    pub jwt_secret: Option<String>,
    /// `HUB_SEAL_KEY` — at-rest AES-GCM sealing key. `None` = preserve-or-mint.
    pub seal_key: Option<String>,
    /// `HUB_EGRESS_GATEWAY_KEY` — optional operator-provisioned `KEY_ID:KEY`.
    /// Required exactly when [`DeployConfig::egress_gateway_url`] is configured.
    pub egress_gateway_key: Option<String>,
    /// `HUB_CLOUDFLARE_API_TOKEN` — scoped route-observation token.
    pub cloudflare_api_token: Option<String>,
    /// `HUB_EMAIL_API_TOKEN` — bearer token for the magic-link email relay.
    pub email_api_token: Option<String>,
    /// `HUB_DELIVERY_ATTESTATION_KEY` — HMAC key shared with a trusted ingress.
    pub delivery_attestation_key: Option<String>,
    /// Removes an already-deployed delivery-attestation key when true.
    pub disable_delivery_attestation: bool,
    /// `HUB_DOMAIN_PROBE_SIGNER_MANIFEST` — Worker terminator signer manifest.
    pub domain_probe_signer_manifest: Option<String>,
    /// `HUB_ROUTE_RESERVATION_KEYRING` — active and retained route HMAC keys.
    pub route_reservation_keyring: Option<String>,
    /// `HUB_RELEASE_EVIDENCE_CONFIG` — atomic role-separated release keys.
    pub release_evidence_config: Option<String>,
}

impl Secrets {
    /// Validates every supplied Worker secret before any provider mutation.
    ///
    /// # Errors
    ///
    /// Returns an error for an explicitly empty secret or a malformed domain
    /// probe or route-reservation manifest.
    pub fn validate(&self) -> Result<()> {
        anyhow::ensure!(
            self.delivery_attestation_key.is_none() || !self.disable_delivery_attestation,
            "delivery attestation cannot be configured and disabled together"
        );
        for (name, value) in [
            ("HUB_JWT_SECRET", self.jwt_secret.as_deref()),
            ("HUB_SEAL_KEY", self.seal_key.as_deref()),
            (
                "HUB_CLOUDFLARE_API_TOKEN",
                self.cloudflare_api_token.as_deref(),
            ),
            ("HUB_EMAIL_API_TOKEN", self.email_api_token.as_deref()),
            ("HUB_EGRESS_GATEWAY_KEY", self.egress_gateway_key.as_deref()),
            (
                "HUB_DELIVERY_ATTESTATION_KEY",
                self.delivery_attestation_key.as_deref(),
            ),
        ] {
            anyhow::ensure!(
                value.is_none_or(|secret| !secret.is_empty()),
                "{name} must not be empty when supplied"
            );
        }
        if let Some(manifest) = &self.domain_probe_signer_manifest {
            aos_hub_service::topology_probe::ManifestDomainProbeTerminatorProvider::from_json(
                manifest,
                "worker_secret",
            )
            .context("invalid Worker domain-probe signer manifest")?;
        }
        if let Some(keyring) = &self.route_reservation_keyring {
            aos_hub_service::service::ConfiguredRouteReservationKeyring::from_json(keyring)
                .context("invalid Worker route reservation keyring")?;
        }
        if let Some(config) = &self.release_evidence_config {
            aos_hub_service::release_receipt_signer::Ed25519ReleaseEvidenceAuthority::from_json(
                "deployment-validation",
                config,
            )
            .context("invalid Worker release evidence configuration")?;
        }
        Ok(())
    }
}

/// Additional optional Worker secrets applied alongside [`Secrets`].
///
/// Kept as a separate defaulted struct so existing [`Secrets`] callers keep
/// working while new CLI flags can wire route-publication manifests and a
/// dedicated internal-auth token separate from `HUB_SEAL_KEY`.
#[derive(Clone, Debug, Default)]
pub struct WorkerExtraSecrets {
    /// `HUB_ROUTE_PUBLICATION_MANIFEST` — signed route-publication manifest
    /// verified against [`DeployConfig::route_publication_public_key`].
    pub route_publication_manifest: Option<String>,
    /// `HUB_INTERNAL_AUTH_TOKEN` — dedicated shared token authenticating
    /// internal Worker-to-`HubDb` RPCs separately from `HUB_SEAL_KEY`.
    pub internal_auth_token: Option<String>,
}

impl WorkerExtraSecrets {
    /// Validates optional extra Worker secrets against `cfg` before provider mutation.
    ///
    /// # Errors
    ///
    /// Returns an error if any supplied secret is empty or if
    /// `HUB_ROUTE_PUBLICATION_MANIFEST` is supplied without a matching
    /// `HUB_ROUTE_PUBLICATION_PUBLIC_KEY` in `cfg`.
    pub fn validate(&self, cfg: &DeployConfig) -> Result<()> {
        for (name, value) in [
            (
                "HUB_ROUTE_PUBLICATION_MANIFEST",
                self.route_publication_manifest.as_deref(),
            ),
            (
                "HUB_INTERNAL_AUTH_TOKEN",
                self.internal_auth_token.as_deref(),
            ),
        ] {
            anyhow::ensure!(
                value.is_none_or(|secret| !secret.is_empty()),
                "{name} must not be empty when supplied"
            );
        }
        if self.route_publication_manifest.is_some() {
            anyhow::ensure!(
                cfg.route_publication_public_key
                    .as_deref()
                    .is_some_and(|key| !key.trim().is_empty()),
                "HUB_ROUTE_PUBLICATION_MANIFEST requires HUB_ROUTE_PUBLICATION_PUBLIC_KEY"
            );
        }
        Ok(())
    }
}

/// The outcome of a deploy: the secrets *freshly minted* this run, so the
/// operator can record values that are otherwise unrecoverable.
///
/// A field is `Some` only when [`deploy`] generated a new random value (the
/// operator passed `None` and the Worker had no prior secret of that name). A
/// secret supplied explicitly or preserved from a previous deploy is reported as
/// `None` — there is nothing new to record.
pub struct Applied {
    /// A freshly minted `HUB_JWT_SECRET`, or `None` if supplied or preserved.
    pub minted_jwt_secret: Option<String>,
    /// A freshly minted `HUB_SEAL_KEY`, or `None` if supplied or preserved.
    pub minted_seal_key: Option<String>,
}

/// Declares whether the target Worker is new or already deployed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeployMode {
    /// Creates an initial Worker version before applying its first secret set.
    Install,
    /// Requires an existing Worker and applies secrets before replacing its code.
    Update,
}

/// Provisions the R2 bucket, KV namespace, and deferred-jobs Queue, then
/// resolves their configuration into a [`DeployConfig`].
///
/// Provisioning is idempotent: a resource that already exists is logged and
/// skipped. Ids are read back from `wrangler … list` (the stable JSON
/// interface) rather than parsed from `create` output.
///
/// # Errors
///
/// Returns an error if the id-discovery `list` calls fail or the named
/// resources cannot be found afterwards.
#[allow(clippy::too_many_arguments)]
pub async fn provision(
    assets: &Assets,
    name: &str,
    bucket: &str,
    kv_title: &str,
    queue: &str,
    egress_gateway_url: Option<&str>,
    external_url: &str,
    deployment_id: Option<&str>,
    database_instance: &str,
    email_relay_url: Option<&str>,
    custom_domains: &[String],
    rate_limit_namespaces: RateLimitNamespaces,
) -> Result<DeployConfig> {
    if let Some(url) = egress_gateway_url {
        let egress = url::Url::parse(url).context("egress gateway URL is invalid")?;
        if egress.scheme() != "https"
            || egress.username() != ""
            || egress.password().is_some()
            || egress.query().is_some()
            || egress.fragment().is_some()
            || egress.path() != "/v1/fetch"
        {
            bail!("egress gateway URL must be an exact HTTPS /v1/fetch endpoint");
        }
    }
    let external = url::Url::parse(external_url).context("external URL is invalid")?;
    if external.scheme() != "https"
        || external.username() != ""
        || external.password().is_some()
        || external.query().is_some()
        || external.fragment().is_some()
        || external.path() != "/"
    {
        bail!("external URL must be an exact HTTPS origin");
    }
    if let Some(deployment_id) = deployment_id {
        anyhow::ensure!(
            !deployment_id.is_empty()
                && deployment_id.len() <= 128
                && deployment_id
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')),
            "deployment ID must be 1-128 ASCII letters, digits, '.', '_', or '-'"
        );
    }
    anyhow::ensure!(
        !database_instance.is_empty()
            && database_instance.len() <= 128
            && database_instance
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')),
        "database instance must be 1-128 ASCII letters, digits, '.', '_', or '-'"
    );
    // The system of record is the `HubDb` Durable Object's colocated SQLite
    // (declared by the `wrangler.toml`
    // `new_sqlite_classes` migration, created on first deploy).
    run_wrangler_tolerant(assets, &r2_create_args(bucket), "r2 bucket create").await;
    // Provider upload ids are opaque. Verify a bucket-level cleanup bound
    // before deploying code that can create multipart uploads. An adequate
    // existing rule is preserved; otherwise a new AOS-owned rule is installed
    // without first removing any protection.
    let lifecycle = run_wrangler(
        assets,
        &r2_multipart_lifecycle_list_args(bucket),
        None,
        None,
    )
    .await
    .context("listing R2 multipart lifecycle rules")?;
    if !r2_lifecycle_has_bounded_multipart_abort(&lifecycle, 7) {
        // A prior AOS rule may itself be the drifted entry. A fresh identity
        // repairs that state without colliding with or first removing any
        // existing rule, preserving cleanup protection at every crash point.
        let lifecycle_rule = format!("aos-abandoned-multipart-{}", uuid::Uuid::new_v4().simple());
        run_wrangler(
            assets,
            &r2_multipart_lifecycle_add_args(bucket, &lifecycle_rule),
            None,
            None,
        )
        .await
        .context("enforcing R2 abandoned multipart lifecycle")?;
    }
    run_wrangler_tolerant(assets, &kv_create_args(kv_title), "kv namespace create").await;
    run_wrangler_tolerant(assets, &queue_create_args(queue), "queue create").await;
    let dlq = queue_dlq_name(queue);
    run_wrangler_tolerant(assets, &queue_create_args(&dlq), "dead-letter queue create").await;

    let kv_list = run_wrangler(assets, &kv_list_args(), None, None).await?;
    let kv_id = parse_kv_id(&kv_list, kv_title)?;

    Ok(DeployConfig {
        name: name.to_string(),
        bucket: bucket.to_string(),
        kv_id,
        queue: queue.to_string(),
        rate_limit_namespaces,
        egress_gateway_url: egress_gateway_url.map(str::to_string),
        external_url: external_url.to_string(),
        deployment_id: deployment_id.map(str::to_string),
        container_rollout: aos_hub_service::container_rollout::ContainerRollout::default(),
        database_instance: database_instance.to_string(),
        email_relay_url: email_relay_url.map(str::to_string),
        // The `worker` CLI overrides this from its `--email-from` flag before
        // staging the config; Email Service is off until a sender is set.
        email_from: None,
        custom_domains: custom_domains.to_vec(),
        layer7_delivery_hosts: Vec::new(),
        secret_version_manifest: None,
        route_publication_public_key: None,
        registry_cache_public_keys: None,
        request_sharding: DEFAULT_REQUEST_SHARDING.to_string(),
        dns_json_endpoint: DEFAULT_DNS_JSON_ENDPOINT.to_string(),
        serve_assets: assets.assets_dir.is_some(),
        // Observability defaults (on, full sampling, no logpush); the `worker`
        // CLI overrides these from its flags before staging the config.
        observability: true,
        head_sampling_rate: 1.0,
        logpush: false,
    })
}

/// Stages the dist + generated `wrangler.toml` into `dir` and returns the config
/// path.
///
/// # Errors
///
/// Returns an error if the dist files cannot be copied or the config cannot be
/// written.
async fn stage_deploy(assets: &Assets, cfg: &DeployConfig, dir: &Path) -> Result<PathBuf> {
    tokio::fs::create_dir_all(dir)
        .await
        .with_context(|| format!("creating deploy staging directory {}", dir.display()))?;
    let source_dist = assets
        .worker_only_dist_dir
        .as_deref()
        .unwrap_or(&assets.dist_dir);
    for f in ["shim.mjs", "index.wasm"] {
        tokio::fs::copy(source_dist.join(f), dir.join(f))
            .await
            .with_context(|| format!("staging {f}"))?;
    }
    // Stage the static-asset bundle next to the config so the generated
    // `directory = "./assets"` resolves. Skipped for a dist without one (then no
    // `[assets]` block is emitted and the Worker serves `/_assets/*` itself).
    if let Some(src) = &assets.assets_dir {
        copy_dir_all(src, &dir.join("assets"))
            .await
            .context("staging the static-asset bundle")?;
    }
    let config = dir.join("wrangler.toml");
    tokio::fs::write(&config, render_wrangler_toml(cfg))
        .await
        .context("writing generated wrangler.toml")?;
    Ok(config)
}

/// Recursively copies the directory tree rooted at `src` into `dst`, creating
/// `dst` and any intermediate directories.
///
/// # Errors
///
/// Returns an error if any directory cannot be created or any entry cannot be
/// read or copied.
async fn copy_dir_all(src: &Path, dst: &Path) -> Result<()> {
    let src = src.to_path_buf();
    let dst = dst.to_path_buf();
    tokio::task::spawn_blocking(move || -> Result<()> {
        if let Some(parent) = dst.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating {}", parent.display()))?;
        }
        aos_fs::tree::copy_tree(
            &src,
            &dst,
            aos_fs::tree::CopyTreeOptions::new()
                .symlinks(aos_fs::tree::SymlinkPolicy::Reject)
                .file_mode(aos_fs::tree::FileModePolicy::Default)
                .durability(aos_fs::Durability::None),
        )
        .with_context(|| format!("copying {} -> {}", src.display(), dst.display()))?;
        Ok(())
    })
    .await
    .context("joining directory copy task")?
}

/// Deploys the staged dist and applies the runtime secrets.
///
/// Stages the dist + generated config into a private temporary directory (cleaned
/// up on return). A first install creates an initial version before attaching
/// secrets; an update lists and applies its requested secret changes before
/// replacing the deployed code. Optional-router updates require the old and new
/// router replicas to accept the challenged overlap key during this sequence.
///
/// Secret application is **idempotent across redeploys**: the Worker's existing
/// secrets are listed and any already-present `HUB_JWT_SECRET` / `HUB_SEAL_KEY`
/// is preserved rather than re-minted. Rotating `HUB_SEAL_KEY`
/// would orphan at-rest sealed data and rotating `HUB_JWT_SECRET` would
/// invalidate every active session, so a fresh value is minted only on a first
/// deploy where the secret is absent (or when the operator passes one explicitly
/// to force a rotation).
///
/// # Errors
///
/// Returns an error if the temp dir, staging, the deploy, the secret listing, or
/// any `secret put` fails.
pub async fn deploy(
    assets: &Assets,
    cfg: &DeployConfig,
    secrets: &Secrets,
    mode: DeployMode,
) -> Result<Applied> {
    deploy_with_extra_secrets(assets, cfg, secrets, &WorkerExtraSecrets::default(), mode).await
}

/// Deploys the staged dist and applies both core [`Secrets`] and optional
/// [`WorkerExtraSecrets`].
///
/// # Errors
///
/// Returns an error if validation, staging, deployment, secret listing, or any
/// `secret put` fails.
pub async fn deploy_with_extra_secrets(
    assets: &Assets,
    cfg: &DeployConfig,
    secrets: &Secrets,
    extra_secrets: &WorkerExtraSecrets,
    mode: DeployMode,
) -> Result<Applied> {
    secrets.validate()?;
    extra_secrets.validate(cfg)?;
    let sharding = if cfg.request_sharding.is_empty() {
        DEFAULT_REQUEST_SHARDING
    } else {
        cfg.request_sharding.as_str()
    };
    anyhow::ensure!(
        matches!(sharding, "off" | "read" | "on"),
        "HUB_REQUEST_SHARDING must be off, read, or on; got {sharding:?}"
    );
    let dns_endpoint = if cfg.dns_json_endpoint.is_empty() {
        DEFAULT_DNS_JSON_ENDPOINT
    } else {
        cfg.dns_json_endpoint.as_str()
    };
    let parsed_dns = url::Url::parse(dns_endpoint).context("HUB_DNS_JSON_ENDPOINT is invalid")?;
    anyhow::ensure!(
        parsed_dns.scheme() == "https",
        "HUB_DNS_JSON_ENDPOINT must use HTTPS"
    );
    anyhow::ensure!(
        cfg.egress_gateway_url.is_some() == secrets.egress_gateway_key.is_some(),
        "HUB_EGRESS_GATEWAY_URL and HUB_EGRESS_GATEWAY_KEY must be configured together"
    );
    if let (Some(url), Some(key)) = (
        cfg.egress_gateway_url.as_deref(),
        secrets.egress_gateway_key.as_deref(),
    ) {
        authenticate_gateway_contract(url, key).await?;
    }
    let work = tempfile::Builder::new()
        .prefix("aos-hub-deploy")
        .tempdir()
        .context("creating a temporary deploy directory")?;
    let work_dir = work.path();
    let config = stage_deploy(assets, cfg, work_dir).await?;

    // A new router-backed Worker first receives a direct-Fetch bootstrap version
    // so its complete secret set exists before the URL is selected. An update
    // keeps the existing transport active while staging a challenged overlap key;
    // operators keep both router key ids accepted until cutover completes.
    let secret_config = if mode == DeployMode::Install && cfg.egress_gateway_url.is_some() {
        let mut direct = cfg.clone();
        direct.egress_gateway_url = None;
        let bootstrap_dir = work_dir.join("direct-bootstrap");
        let bootstrap_config = stage_deploy(assets, &direct, &bootstrap_dir).await?;
        run_wrangler(
            assets,
            &deploy_args(&bootstrap_config),
            None,
            Some(&bootstrap_dir),
        )
        .await?;
        bootstrap_config
    } else if mode == DeployMode::Install {
        run_wrangler(assets, &deploy_args(&config), None, Some(work_dir)).await?;
        config.clone()
    } else {
        config.clone()
    };

    let listed = run_wrangler(assets, &secret_list_args(&secret_config), None, None).await?;
    let existing = parse_secret_names(&listed)?;
    let release_evidence_present = secrets.release_evidence_config.is_some()
        || existing
            .iter()
            .any(|name| name == "HUB_RELEASE_EVIDENCE_CONFIG");
    anyhow::ensure!(
        !release_evidence_present || cfg.deployment_id.is_some(),
        "--deployment-id is required when release evidence signing is configured"
    );

    // Secrets survive `wrangler deploy` when omitted from configuration. The
    // pre-cutover name is never consumed by either transport.
    if existing.iter().any(|name| name == "HUB_EGRESS_SHARED_KEY") {
        delete_secret(assets, "HUB_EGRESS_SHARED_KEY", &secret_config).await?;
    }

    let minted_jwt_secret = apply_secret(
        assets,
        "HUB_JWT_SECRET",
        secrets.jwt_secret.as_deref(),
        &existing,
        &secret_config,
    )
    .await?;
    let minted_seal_key = apply_secret(
        assets,
        "HUB_SEAL_KEY",
        secrets.seal_key.as_deref(),
        &existing,
        &secret_config,
    )
    .await?;
    if let Some(key) = &secrets.egress_gateway_key {
        // The authenticated challenge above is deliberately before both
        // deployment and secret rotation. On update, the currently selected
        // router must accept this overlap key until the URL cutover completes.
        put_secret(assets, "HUB_EGRESS_GATEWAY_KEY", key, &secret_config).await?;
    }
    match secrets.cloudflare_api_token.as_deref() {
        Some(token) => {
            put_secret(assets, "HUB_CLOUDFLARE_API_TOKEN", token, &secret_config).await?
        }
        None if existing
            .iter()
            .any(|name| name == "HUB_CLOUDFLARE_API_TOKEN") => {}
        None => bail!(
            "HUB_CLOUDFLARE_API_TOKEN is required on first deploy; pass --cloudflare-api-token"
        ),
    }
    if let Some(tok) = &secrets.email_api_token {
        put_secret(assets, "HUB_EMAIL_API_TOKEN", tok, &secret_config).await?;
    }
    if let Some(key) = &secrets.delivery_attestation_key {
        put_secret(assets, "HUB_DELIVERY_ATTESTATION_KEY", key, &secret_config).await?;
    } else if secrets.disable_delivery_attestation
        && existing
            .iter()
            .any(|name| name == "HUB_DELIVERY_ATTESTATION_KEY")
    {
        delete_secret(assets, "HUB_DELIVERY_ATTESTATION_KEY", &secret_config).await?;
    }
    match &secrets.domain_probe_signer_manifest {
        Some(manifest) => {
            // Parse before changing the live secret so an invalid deployment
            // cannot replace the last known-good responder configuration.
            aos_hub_service::topology_probe::ManifestDomainProbeTerminatorProvider::from_json(
                manifest,
                "worker_secret",
            )
            .context("invalid Worker domain-probe signer manifest")?;
            put_secret(
                assets,
                "HUB_DOMAIN_PROBE_SIGNER_MANIFEST",
                manifest,
                &secret_config,
            )
            .await?;
        }
        None if !existing
            .iter()
            .any(|name| name == "HUB_DOMAIN_PROBE_SIGNER_MANIFEST") =>
        {
            // An empty manifest keeps the responder explicitly unready until
            // exact endpoint-generation material is deployed.
            put_secret(
                assets,
                "HUB_DOMAIN_PROBE_SIGNER_MANIFEST",
                "[]",
                &secret_config,
            )
            .await?;
        }
        None => {}
    }
    match &secrets.route_reservation_keyring {
        Some(manifest) => {
            aos_hub_service::service::ConfiguredRouteReservationKeyring::from_json(manifest)
                .context("invalid Worker route reservation keyring")?;
            put_secret(
                assets,
                "HUB_ROUTE_RESERVATION_KEYRING",
                manifest,
                &secret_config,
            )
            .await?;
        }
        None if existing
            .iter()
            .any(|name| name == "HUB_ROUTE_RESERVATION_KEYRING") => {}
        None => bail!(
            "HUB_ROUTE_RESERVATION_KEYRING is required on first deploy; pass --route-reservation-keys-file"
        ),
    }
    match &secrets.release_evidence_config {
        Some(config) => {
            put_secret(
                assets,
                "HUB_RELEASE_EVIDENCE_CONFIG",
                config,
                &secret_config,
            )
            .await?;
        }
        None if existing
            .iter()
            .any(|name| name == "HUB_RELEASE_EVIDENCE_CONFIG") => {}
        None => {}
    }
    if let Some(manifest) = &extra_secrets.route_publication_manifest {
        put_secret(
            assets,
            "HUB_ROUTE_PUBLICATION_MANIFEST",
            manifest,
            &secret_config,
        )
        .await?;
    } else if cfg.route_publication_public_key.is_some()
        && !existing
            .iter()
            .any(|name| name == "HUB_ROUTE_PUBLICATION_MANIFEST")
    {
        bail!(
            "HUB_ROUTE_PUBLICATION_PUBLIC_KEY requires HUB_ROUTE_PUBLICATION_MANIFEST to be configured"
        );
    }
    if let Some(token) = &extra_secrets.internal_auth_token {
        put_secret(assets, "HUB_INTERNAL_AUTH_TOKEN", token, &secret_config).await?;
    }

    if mode == DeployMode::Update || cfg.egress_gateway_url.is_some() {
        // Updates publish only after every requested secret mutation succeeds.
        // A first router install likewise selects its URL only after the key.
        run_wrangler(assets, &deploy_args(&config), None, Some(work_dir)).await?;
    }

    if cfg.egress_gateway_url.is_none()
        && existing.iter().any(|name| name == "HUB_EGRESS_GATEWAY_KEY")
    {
        // Direct Fetch is active before the unused router credential is removed,
        // so a failed cleanup cannot make the Worker unavailable.
        delete_secret(assets, "HUB_EGRESS_GATEWAY_KEY", &config).await?;
    }

    Ok(Applied {
        minted_jwt_secret,
        minted_seal_key,
    })
}

/// Proves the configured gateway serves the operator-provisioned shared key.
///
/// This is a contract challenge rather than a health check: the request and
/// response use distinct HMAC domains, a fresh nonce, and bounded timestamps.
/// It runs before `wrangler deploy` and before any Worker secret write, so a
/// missing or stale gateway key cannot create or rotate a Worker deployment.
async fn authenticate_gateway_contract(gateway_url: &str, shared_key: &str) -> Result<()> {
    let (key_id, key_text) = shared_key
        .split_once(':')
        .context("hardened-egress shared secret must be KEY_ID:KEY")?;
    anyhow::ensure!(
        !key_id.is_empty()
            && key_id.len() <= 64
            && key_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')),
        "invalid hardened-egress key id"
    );
    let key = crate::auth::seal::parse_key(key_text.as_bytes())
        .context("invalid operator-provisioned hardened-egress shared key")?;
    let mut challenge_url = url::Url::parse(gateway_url).context("invalid hardened-egress URL")?;
    challenge_url.set_path("/v1/challenge");
    challenge_url.set_query(None);
    let nonce = aos_crypto::nonce::try_random_base64url_fixed::<32>()?;
    let timestamp = aos_hub_model::clock::now_unix_secs();
    let evidence = aos_hub_service::egress_protocol::ChallengeObservation {
        timestamp,
        nonce: &nonce,
    };
    let signature = aos_hub_service::egress_protocol::sign_challenge(&key, &evidence)?;
    let response = crate::fetch::hardened_client()
        .await
        .post(challenge_url)
        .header(
            "x-aos-egress-contract",
            aos_hub_service::egress_protocol::CONTRACT,
        )
        .header("x-aos-egress-key-id", key_id)
        .header("x-aos-egress-timestamp", timestamp.to_string())
        .header("x-aos-egress-nonce", &nonce)
        .header("x-aos-egress-signature", signature)
        .send()
        .await
        .context("authenticated hardened-egress challenge failed")?;
    anyhow::ensure!(
        response.status() == reqwest::StatusCode::NO_CONTENT,
        "authenticated hardened-egress challenge returned HTTP {}",
        response.status()
    );
    verify_gateway_challenge_response(key_id, &key, &nonce, &response)
}

fn verify_gateway_challenge_response(
    key_id: &str,
    key: &[u8],
    nonce: &str,
    response: &reqwest::Response,
) -> Result<()> {
    anyhow::ensure!(
        required_challenge_header(response, "x-aos-egress-contract")?
            == aos_hub_service::egress_protocol::CONTRACT,
        "hardened-egress challenge contract mismatch"
    );
    anyhow::ensure!(
        required_challenge_header(response, "x-aos-egress-key-id")? == key_id,
        "hardened-egress challenge key id mismatch"
    );
    anyhow::ensure!(
        required_challenge_header(response, "x-aos-egress-nonce")? == nonce,
        "hardened-egress challenge nonce mismatch"
    );
    let timestamp =
        required_challenge_header(response, "x-aos-egress-timestamp")?.parse::<i64>()?;
    let now = aos_hub_model::clock::now_unix_secs();
    require_fresh_challenge_timestamp(timestamp, now)?;
    aos_hub_service::egress_protocol::verify_challenge_response(
        key,
        &aos_hub_service::egress_protocol::ChallengeObservation { timestamp, nonce },
        required_challenge_header(response, "x-aos-egress-signature")?,
    )
}

fn require_fresh_challenge_timestamp(timestamp: i64, now: i64) -> Result<()> {
    let age = now
        .checked_sub(timestamp)
        .context("hardened-egress challenge response timestamp overflow")?;
    anyhow::ensure!(
        age >= 0,
        "hardened-egress challenge response is in the future"
    );
    anyhow::ensure!(age <= 60, "hardened-egress challenge response is stale");
    Ok(())
}

fn required_challenge_header<'a>(
    response: &'a reqwest::Response,
    name: &'static str,
) -> Result<&'a str> {
    response
        .headers()
        .get(name)
        .context("hardened-egress challenge response omitted a required header")?
        .to_str()
        .context("hardened-egress challenge response header is not text")
}

/// Resolves and applies one preserve-or-mint secret, returning a freshly minted
/// value to report (or `None` when supplied or preserved).
///
/// Precedence: an explicit `provided` value is always pushed (an intentional
/// rotation); otherwise a secret already present in `existing` is left untouched;
/// otherwise a fresh 32-byte hex value is minted and pushed.
///
/// # Errors
///
/// Returns an error if the `wrangler secret put` invocation fails.
async fn apply_secret(
    assets: &Assets,
    name: &str,
    provided: Option<&str>,
    existing: &[String],
    config: &Path,
) -> Result<Option<String>> {
    match provided {
        Some(value) => {
            put_secret(assets, name, value, config).await?;
            Ok(None)
        }
        None if existing.iter().any(|n| n == name) => Ok(None),
        None => {
            let minted = generate_hex_secret(32)?;
            put_secret(assets, name, &minted, config).await?;
            Ok(Some(minted))
        }
    }
}

/// Sets one Worker secret via `wrangler secret put` (value piped on stdin).
///
/// # Errors
///
/// Returns an error if the `wrangler secret put` invocation fails.
async fn put_secret(assets: &Assets, name: &str, value: &str, config: &Path) -> Result<()> {
    run_wrangler(assets, &secret_put_args(name, config), Some(value), None)
        .await
        .with_context(|| format!("setting secret {name}"))?;
    Ok(())
}

/// Removes one obsolete Worker secret through Wrangler.
async fn delete_secret(assets: &Assets, name: &str, config: &Path) -> Result<()> {
    run_wrangler(assets, &secret_delete_args(name, config), Some("y\n"), None)
        .await
        .with_context(|| format!("deleting obsolete secret {name}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_profile_has_only_r2_and_public_edge_bindings() {
        let cfg = HybridDeployConfig {
            name: "aos-hybrid".into(),
            bucket: "aos-hybrid-surfaces".into(),
            deployment_id: "deployment-1".into(),
            external_url: "https://hub.example.test".into(),
            native_origin_url: "https://native.example.test".into(),
            custom_domains: vec!["hub.example.test".into()],
            serve_assets: true,
            direct_upload: None,
            direct_upload_queues: None,
        };
        let source = render_hybrid_wrangler_toml(&cfg).unwrap();
        let parsed: toml::Value = toml::from_str(&source).unwrap();
        assert_eq!(parsed["vars"]["HUB_TOPOLOGY"].as_str(), Some("hybrid"));
        let flags = parsed["compatibility_flags"].as_array().unwrap();
        assert!(flags
            .iter()
            .any(|flag| flag.as_str() == Some("enable_request_signal")));
        assert_eq!(
            parsed["vars"]["HUB_DEPLOYMENT_ID"].as_str(),
            Some("deployment-1")
        );
        assert_eq!(
            parsed["r2_buckets"][0]["bucket_name"].as_str(),
            Some(cfg.bucket.as_str())
        );
        assert_eq!(
            parsed["durable_objects"]["bindings"][0]["name"].as_str(),
            Some("HYBRID_OBJECT_GUARD")
        );
        assert_eq!(
            parsed["migrations"][0]["new_sqlite_classes"][0].as_str(),
            Some("HybridObjectGuard")
        );
        assert_eq!(
            parsed["durable_objects"]["bindings"][1]["name"].as_str(),
            Some("HYBRID_BINDING_STATE")
        );
        assert_eq!(
            parsed["migrations"][1]["new_sqlite_classes"][0].as_str(),
            Some("HybridBindingState")
        );
        assert_eq!(parsed["durable_objects"]["bindings"].as_array().unwrap().len(), 2);
        assert!(parsed.get("queues").is_none());
        assert!(parsed.get("kv_namespaces").is_none());
        assert!(parsed.get("triggers").is_none());

        let mut looped = cfg;
        looped.native_origin_url = looped.external_url.clone();
        assert!(render_hybrid_wrangler_toml(&looped).is_err());
    }

    #[test]
    fn kv_id_parses_by_title() {
        let json = r#"[{"id":"ns-1","title":"other"},{"id":"ns-2","title":"SESSIONS"}]"#;
        assert_eq!(parse_kv_id(json, "SESSIONS").unwrap(), "ns-2");
        assert!(parse_kv_id(json, "absent").is_err());
    }

    #[test]
    fn secret_names_parse_bare_envelope_and_prelude() {
        let bare = r#"[{"name":"HUB_JWT_SECRET","type":"secret_text"},
                       {"name":"HUB_SEAL_KEY","type":"secret_text"}]"#;
        assert_eq!(
            parse_secret_names(bare).unwrap(),
            ["HUB_JWT_SECRET", "HUB_SEAL_KEY"]
        );

        let env = r#"{"result":[{"name":"HUB_SEAL_KEY","type":"secret_text"}]}"#;
        assert_eq!(parse_secret_names(env).unwrap(), ["HUB_SEAL_KEY"]);

        // A progress prelude printed before the JSON payload is skipped.
        let with_prelude = "⛅️ wrangler 4.20.0\n[]";
        assert!(parse_secret_names(with_prelude).unwrap().is_empty());
    }

    #[test]
    fn generated_secret_is_hex_of_expected_length() {
        let s = generate_hex_secret(32).unwrap();
        assert_eq!(s.len(), 64);
        assert!(s.chars().all(|c| c.is_ascii_hexdigit()));
        // Two draws differ with overwhelming probability.
        assert_ne!(s, generate_hex_secret(32).unwrap());
    }

    #[test]
    fn argv_builders_match_wrangler_grammar() {
        assert_eq!(r2_create_args("bkt"), ["r2", "bucket", "create", "bkt"]);
        assert_eq!(
            r2_multipart_lifecycle_list_args("bkt"),
            ["r2", "bucket", "lifecycle", "list", "bkt"]
        );
        assert_eq!(
            r2_multipart_lifecycle_add_args("bkt", "aos-rule"),
            [
                "r2",
                "bucket",
                "lifecycle",
                "add",
                "bkt",
                "aos-rule",
                "",
                "--abort-multipart-days",
                "7",
                "--force",
            ]
        );
        assert_eq!(
            kv_create_args("SESSIONS"),
            ["kv", "namespace", "create", "SESSIONS"]
        );
        assert_eq!(kv_list_args(), ["kv", "namespace", "list"]);
        assert_eq!(queue_create_args("jobs"), ["queues", "create", "jobs"]);
        assert_eq!(
            secret_put_args("HUB_JWT_SECRET", Path::new("/tmp/w.toml")),
            ["secret", "put", "HUB_JWT_SECRET", "--config", "/tmp/w.toml"]
        );
        assert_eq!(
            secret_list_args(Path::new("/tmp/w.toml")),
            ["secret", "list", "--config", "/tmp/w.toml"]
        );
        assert_eq!(
            secret_delete_args("OLD_SECRET", Path::new("/tmp/w.toml")),
            ["secret", "delete", "OLD_SECRET", "--config", "/tmp/w.toml"]
        );
        assert_eq!(
            deploy_args(Path::new("/tmp/w.toml")),
            ["deploy", "--config", "/tmp/w.toml"]
        );
    }

    #[test]
    fn lifecycle_listing_requires_enabled_all_prefix_abort_bound() {
        let default = "name: Default Multipart Abort Rule\n\
                       enabled: Yes\n\
                       prefix: (all prefixes)\n\
                       action: Abort incomplete multipart uploads after 7 days";
        assert!(r2_lifecycle_has_bounded_multipart_abort(default, 7));
        assert!(!r2_lifecycle_has_bounded_multipart_abort(default, 6));
        assert!(!r2_lifecycle_has_bounded_multipart_abort(
            &default.replace("enabled: Yes", "enabled: No"),
            7,
        ));
        assert!(!r2_lifecycle_has_bounded_multipart_abort(
            &default.replace("(all prefixes)", "objects/"),
            7,
        ));
    }

    fn sample_deploy_config() -> DeployConfig {
        DeployConfig {
            name: "aos-hub".into(),
            bucket: "aos-hub-surfaces".into(),
            kv_id: "kv-id".into(),
            queue: "aos-hub-jobs".into(),
            rate_limit_namespaces: RateLimitNamespaces::from_base(1000).unwrap(),
            egress_gateway_url: None,
            external_url: "https://aos.example.com".into(),
            deployment_id: None,
            container_rollout: aos_hub_service::container_rollout::ContainerRollout::default(),
            database_instance: "hub".into(),
            email_relay_url: None,
            email_from: None,
            custom_domains: vec![],
            layer7_delivery_hosts: vec![],
            secret_version_manifest: None,
            route_publication_public_key: None,
            registry_cache_public_keys: None,
            request_sharding: DEFAULT_REQUEST_SHARDING.into(),
            dns_json_endpoint: DEFAULT_DNS_JSON_ENDPOINT.into(),
            serve_assets: false,
            observability: true,
            head_sampling_rate: 1.0,
            logpush: false,
        }
    }

    #[test]
    fn rendered_toml_has_bindings_vars_and_no_build() {
        let cfg = DeployConfig {
            deployment_id: Some("0123456789abcdef".into()),
            container_rollout: aos_hub_service::container_rollout::ContainerRollout::all_enabled(),
            custom_domains: vec!["aos.example.com".into()],
            ..sample_deploy_config()
        };
        let toml = render_wrangler_toml(&cfg);
        // Parses as valid TOML.
        let parsed: toml::Value = toml::from_str(&toml).expect("valid TOML");
        assert_eq!(parsed["name"].as_str(), Some("aos-hub"));
        assert_eq!(parsed["main"].as_str(), Some("shim.mjs"));
        assert_eq!(parsed["vars"]["HUB_REQUEST_SHARDING"].as_str(), Some("on"));
        assert_eq!(parsed["vars"]["HUB_TOPOLOGY"].as_str(), Some("worker_only"));
        assert_eq!(
            parsed["vars"]["HUB_OCI_PULL_ENABLED"].as_str(),
            Some("true")
        );
        assert_eq!(
            parsed["vars"]["HUB_OCI_PUSH_ENABLED"].as_str(),
            Some("true")
        );
        assert_eq!(
            parsed["vars"]["HUB_OCI_VERIFIED_PUBLICATION_ENABLED"].as_str(),
            Some("true")
        );
        assert_eq!(
            parsed["vars"]["HUB_OCI_ADMINISTRATION_ENABLED"].as_str(),
            Some("true")
        );
        assert_eq!(parsed["vars"]["HUB_OCI_GC_ENABLED"].as_str(), Some("true"));
        assert_eq!(
            parsed["vars"]["HUB_EXTERNAL_URL"].as_str(),
            Some("https://aos.example.com")
        );
        assert!(parsed["vars"]
            .get("HUB_DEFAULT_PUBLIC_DELIVERY_URL")
            .is_none());
        assert!(parsed["vars"].get("HUB_DEFAULT_BUCKET").is_none());
        assert_eq!(
            parsed["vars"]["HUB_DEPLOYMENT_ID"].as_str(),
            Some("0123456789abcdef")
        );
        // Root bootstrap is CLI-driven now; the worker no longer reads it.
        assert!(parsed["vars"].get("HUB_ROOT_EMAIL").is_none());
        // The custom domain is bound via a custom_domain route.
        assert_eq!(
            parsed["routes"][0]["pattern"].as_str(),
            Some("aos.example.com")
        );
        assert_eq!(parsed["routes"][0]["custom_domain"].as_bool(), Some(true));
        // Placement is hardcoded `off` (never `smart`): the Worker runs at the
        // edge near each client, rather than being pinned to HubDb's region.
        // Emitting it every deploy reverts any dashboard toggle to smart.
        assert_eq!(parsed["placement"]["mode"].as_str(), Some("off"));
        assert_eq!(
            parsed["limits"]["cpu_ms"].as_integer(),
            Some(i64::from(WORKER_CPU_LIMIT_MS))
        );
        assert_eq!(
            parsed["limits"]["subrequests"].as_integer(),
            Some(i64::from(WORKER_SUBREQUEST_LIMIT))
        );
        assert_eq!(parsed["kv_namespaces"][0]["id"].as_str(), Some("kv-id"));
        let durable_objects = parsed["durable_objects"]["bindings"]
            .as_array()
            .expect("durable-object bindings");
        let binding_names = durable_objects
            .iter()
            .filter_map(|binding| binding["name"].as_str())
            .collect::<Vec<_>>();
        assert_eq!(
            binding_names,
            [
                "COORDINATOR",
                "HUB_DB",
                "HUB_CONTROL_SHARDS",
                "HUB_TENANT_SHARDS",
                "HUB_REGISTRY_SHARDS",
                "HUB_CACHE_SHARDS",
            ]
        );
        let migrations = parsed["migrations"].as_array().expect("migrations");
        assert_eq!(migrations.len(), 1);
        assert_eq!(
            migrations[0]["new_sqlite_classes"]
                .as_array()
                .expect("production SQLite class")
                .iter()
                .filter_map(toml::Value::as_str)
                .collect::<Vec<_>>(),
            ["HubDb"]
        );
        assert_eq!(migrations[0]["tag"].as_str(), Some("production-base-v1"));
        assert_eq!(
            migrations[0]["new_classes"]
                .as_array()
                .expect("production execution classes")
                .iter()
                .filter_map(toml::Value::as_str)
                .collect::<Vec<_>>(),
            [
                "CoordinatorObject",
                "HubControlShard",
                "HubTenantShard",
                "HubRegistryShard",
                "HubCacheShard",
            ]
        );
        assert_eq!(
            parsed["queues"]["producers"][0]["binding"].as_str(),
            Some("JOBS")
        );
        assert_eq!(
            parsed["queues"]["producers"][0]["queue"].as_str(),
            Some("aos-hub-jobs")
        );
        assert_eq!(
            parsed["queues"]["consumers"][0]["queue"].as_str(),
            Some("aos-hub-jobs")
        );
        assert_eq!(
            parsed["queues"]["consumers"][0]["max_batch_size"].as_integer(),
            Some(10)
        );
        assert_eq!(
            parsed["queues"]["consumers"][0]["max_batch_timeout"].as_integer(),
            Some(5)
        );
        assert_eq!(
            parsed["queues"]["consumers"][0]["max_concurrency"].as_integer(),
            Some(4)
        );
        assert_eq!(
            parsed["queues"]["consumers"][0]["max_retries"].as_integer(),
            Some(i64::from(WORKER_QUEUE_MAX_RETRIES))
        );
        assert_eq!(
            parsed["queues"]["consumers"][0]["message_retention_period"].as_integer(),
            Some(i64::try_from(WORKER_QUEUE_MESSAGE_RETENTION_SECS).unwrap())
        );
        assert_eq!(
            parsed["queues"]["consumers"][0]["dead_letter_queue"].as_str(),
            Some("aos-hub-jobs-dlq")
        );
        assert_eq!(
            parsed["ratelimits"][0]["namespace_id"].as_str(),
            Some("1001")
        );
        assert_eq!(
            parsed["ratelimits"][1]["namespace_id"].as_str(),
            Some("1002")
        );
        assert_eq!(
            parsed["ratelimits"][2]["namespace_id"].as_str(),
            Some("1003")
        );
        assert!(parsed["vars"].get("HUB_EGRESS_GATEWAY_URL").is_none());
        assert!(parsed.get("services").is_none());
        assert_eq!(parsed["triggers"]["crons"][0].as_str(), Some(INDEXER_CRON));
        // No build command — we deploy the prebuilt dist.
        assert!(parsed.get("build").is_none());
        // serve_assets = false omits the [assets] binding.
        assert!(parsed.get("assets").is_none());
        // Observability on by default, full sampling; logpush omitted.
        assert_eq!(parsed["observability"]["enabled"].as_bool(), Some(true));
        assert_eq!(
            parsed["observability"]["head_sampling_rate"].as_float(),
            Some(1.0)
        );
        assert!(parsed.get("logpush").is_none());
    }

    #[test]
    fn rendered_toml_observability_off_and_logpush_on() {
        let cfg = DeployConfig {
            observability: false,
            head_sampling_rate: 0.25,
            logpush: true,
            ..sample_deploy_config()
        };
        let parsed: toml::Value = toml::from_str(&render_wrangler_toml(&cfg)).expect("valid TOML");
        // Disabled observability omits the block entirely; logpush is set.
        assert!(parsed.get("observability").is_none());
        assert_eq!(parsed["logpush"].as_bool(), Some(true));
    }

    #[test]
    fn rendered_toml_binds_static_assets_when_requested() {
        let cfg = DeployConfig {
            serve_assets: true,
            ..sample_deploy_config()
        };
        let parsed: toml::Value = toml::from_str(&render_wrangler_toml(&cfg)).expect("valid TOML");
        // The CDN-edge static-asset directory is bound, with literal matching so
        // non-asset paths still fall through to the Worker.
        assert_eq!(parsed["assets"]["directory"].as_str(), Some("./assets"));
        assert_eq!(parsed["assets"]["html_handling"].as_str(), Some("none"));
    }

    #[test]
    fn rendered_toml_emits_send_email_binding_when_from_set() {
        let base = DeployConfig {
            email_from: Some("noreply@example.com".into()),
            ..sample_deploy_config()
        };
        let parsed: toml::Value = toml::from_str(&render_wrangler_toml(&base)).expect("valid TOML");
        // The Email Service binding is emitted with the EMAIL name and remote=true.
        assert_eq!(parsed["send_email"][0]["name"].as_str(), Some("EMAIL"));
        assert_eq!(parsed["send_email"][0]["remote"].as_bool(), Some(true));
        // The sender address is baked into [vars].
        assert_eq!(
            parsed["vars"]["HUB_EMAIL_FROM"].as_str(),
            Some("noreply@example.com")
        );

        // With no email_from, neither the binding nor the var appears.
        let none = DeployConfig {
            email_from: None,
            ..base
        };
        let parsed: toml::Value = toml::from_str(&render_wrangler_toml(&none)).expect("valid TOML");
        assert!(parsed.get("send_email").is_none());
        assert!(parsed["vars"].get("HUB_EMAIL_FROM").is_none());
    }

    #[test]
    fn toml_string_escapes_quotes_and_backslashes() {
        assert_eq!(toml_string(r#"a"b\c"#), r#""a\"b\\c""#);
    }

    #[test]
    fn rendered_toml_selects_optional_egress_gateway() {
        let cfg = DeployConfig {
            egress_gateway_url: Some("https://egress.example.com/v1/fetch".into()),
            ..sample_deploy_config()
        };
        let parsed: toml::Value = toml::from_str(&render_wrangler_toml(&cfg)).unwrap();
        assert_eq!(
            parsed["vars"]["HUB_EGRESS_GATEWAY_URL"].as_str(),
            Some("https://egress.example.com/v1/fetch")
        );
    }

    #[test]
    fn rendered_worker_only_toml_emits_parity_vars_and_dlq() {
        let cfg = DeployConfig {
            layer7_delivery_hosts: vec!["cdn.example.com".into(), "cache.example.com".into()],
            secret_version_manifest: Some(r#"{"versions":{"s1":"v1"}}"#.into()),
            route_publication_public_key: Some("a".repeat(64)),
            registry_cache_public_keys: Some(r#"{"cache":"pubkey"}"#.into()),
            request_sharding: "read".into(),
            dns_json_endpoint: "https://cloudflare-dns.com/dns-query".into(),
            ..sample_deploy_config()
        };
        let parsed: toml::Value = toml::from_str(&render_wrangler_toml(&cfg)).expect("valid TOML");

        assert_eq!(
            parsed["vars"]["HUB_LAYER7_DELIVERY_HOSTS"].as_str(),
            Some("cdn.example.com,cache.example.com")
        );
        assert_eq!(
            parsed["vars"]["HUB_SECRET_VERSION_MANIFEST"].as_str(),
            Some(r#"{"versions":{"s1":"v1"}}"#)
        );
        assert_eq!(
            parsed["vars"]["HUB_ROUTE_PUBLICATION_PUBLIC_KEY"].as_str(),
            Some("a".repeat(64).as_str())
        );
        assert_eq!(
            parsed["vars"]["HUB_REGISTRY_CACHE_PUBLIC_KEYS"].as_str(),
            Some(r#"{"cache":"pubkey"}"#)
        );
        assert_eq!(
            parsed["vars"]["HUB_REQUEST_SHARDING"].as_str(),
            Some("read")
        );
        assert_eq!(
            parsed["vars"]["HUB_DNS_JSON_ENDPOINT"].as_str(),
            Some("https://cloudflare-dns.com/dns-query")
        );
        assert_eq!(
            parsed["queues"]["consumers"][0]["max_retries"].as_integer(),
            Some(5)
        );
        assert_eq!(
            parsed["queues"]["consumers"][0]["dead_letter_queue"].as_str(),
            Some("aos-hub-jobs-dlq")
        );

        let extras = WorkerExtraSecrets {
            route_publication_manifest: Some(r#"{"signed":"manifest"}"#.into()),
            internal_auth_token: Some("internal-secret-token".into()),
        };
        assert!(extras.validate(&cfg).is_ok());

        let mut missing_pubkey = cfg;
        missing_pubkey.route_publication_public_key = None;
        assert!(extras.validate(&missing_pubkey).is_err());

        let empty_internal = WorkerExtraSecrets {
            route_publication_manifest: None,
            internal_auth_token: Some(String::new()),
        };
        assert!(empty_internal.validate(&missing_pubkey).is_err());
    }

    #[test]
    fn rendered_hybrid_toml_emits_direct_upload_dlqs_and_observability() {
        let cfg = HybridDeployConfig {
            name: "aos-hybrid".into(),
            bucket: "aos-hybrid-surfaces".into(),
            deployment_id: "deployment-1".into(),
            external_url: "https://hub.example.test".into(),
            native_origin_url: "https://native.example.test".into(),
            custom_domains: vec!["hub.example.test".into()],
            serve_assets: true,
            direct_upload: Some(HybridDirectUploadDeployConfig {
                deployment_id: "deployment-1".into(),
                bucket_namespace: "r2-ns-1".into(),
                account_id: "0123456789abcdef0123456789abcdef".into(),
                bucket_name: "aos-hybrid-surfaces".into(),
                credential_id: "cred-1".into(),
                credential_generation: 1,
                secret_version_ref: "v1".into(),
                checksum_algorithm: "sha256".into(),
                private_policy_id: "private-stage-v1".into(),
                clock_uncertainty_seconds: 2,
                maximum_object_bytes: None,
                s3_endpoint_origin: None,
            }),
            direct_upload_queues: Some(HybridDirectUploadQueueConfig {
                bulk: "aos-hub-verify-bulk".into(),
                metadata: "aos-hub-verify-meta".into(),
                maximum_parallel_objects: 4,
                bulk_delivery_policy: aos_hub_db::direct_upload::DirectQueueDeliveryPolicy {
                    maximum_batch_size: aos_hub_db::direct_upload::WireInteger::new(2),
                    maximum_concurrent_invocations: Some(
                        aos_hub_db::direct_upload::WireInteger::new(2),
                    ),
                },
                metadata_delivery_policy: aos_hub_db::direct_upload::DirectQueueDeliveryPolicy {
                    maximum_batch_size: aos_hub_db::direct_upload::WireInteger::new(4),
                    maximum_concurrent_invocations: Some(
                        aos_hub_db::direct_upload::WireInteger::new(2),
                    ),
                },
            }),
        };
        let extras = HybridDeployExtras {
            rate_limit_namespaces: RateLimitNamespaces::from_base(3000).unwrap(),
            layer7_delivery_hosts: vec!["edge.example.test".into(), "dl.example.test".into()],
            observability: true,
            head_sampling_rate: 0.5,
            logpush: true,
        };
        let rendered = render_hybrid_wrangler_toml_with_extras(&cfg, &extras).unwrap();
        let parsed: toml::Value = toml::from_str(&rendered).expect("valid TOML");

        assert_eq!(parsed["logpush"].as_bool(), Some(true));
        assert_eq!(parsed["observability"]["enabled"].as_bool(), Some(true));
        assert_eq!(
            parsed["observability"]["head_sampling_rate"].as_float(),
            Some(0.5)
        );
        assert_eq!(
            parsed["vars"]["HUB_LAYER7_DELIVERY_HOSTS"].as_str(),
            Some("edge.example.test,dl.example.test")
        );
        assert_eq!(parsed["vars"]["HUB_DIRECT_UPLOAD_MANAGED_R2"].as_str(), Some("true"));
        assert!(parsed.get("kv_namespaces").is_none());
        assert!(parsed.get("version_metadata").is_none());
        assert!(parsed.get("ratelimits").is_none());
        assert_eq!(parsed["limits"]["subrequests"].as_integer(), Some(1_000));

        let consumers = parsed["queues"]["consumers"]
            .as_array()
            .expect("queue consumers");
        assert_eq!(consumers.len(), 2);
        assert_eq!(
            consumers[0]["dead_letter_queue"].as_str(),
            Some(queue_dlq_name("aos-hub-verify-bulk").as_str())
        );
        assert_eq!(
            consumers[1]["dead_letter_queue"].as_str(),
            Some(queue_dlq_name("aos-hub-verify-meta").as_str())
        );

        let mut obs_off = extras;
        obs_off.observability = false;
        obs_off.logpush = false;
        let parsed_off: toml::Value =
            toml::from_str(&render_hybrid_wrangler_toml_with_extras(&cfg, &obs_off).unwrap())
                .unwrap();
        assert!(parsed_off.get("observability").is_none());
        assert!(parsed_off.get("logpush").is_none());

        let mut with_max = cfg;
        with_max.direct_upload.as_mut().unwrap().maximum_object_bytes =
            Some(2 * 1024 * 1024 * 1024);
        let parsed_max: toml::Value =
            toml::from_str(&render_hybrid_wrangler_toml(&with_max).unwrap()).unwrap();
        assert_eq!(
            parsed_max["vars"]["HUB_DIRECT_UPLOAD_MAX_OBJECT_BYTES"].as_str(),
            Some("2147483648")
        );
    }

    #[test]
    fn rate_limit_namespace_ranges_are_isolated_and_bounded() {
        assert_eq!(
            RateLimitNamespaces::from_base(1000).unwrap(),
            RateLimitNamespaces {
                burst5: "1001".into(),
                burst10: "1002".into(),
                browse120: "1003".into(),
            }
        );
        assert_eq!(
            RateLimitNamespaces::from_base(2000).unwrap(),
            RateLimitNamespaces {
                burst5: "2001".into(),
                burst10: "2002".into(),
                browse120: "2003".into(),
            }
        );
        assert!(RateLimitNamespaces::from_base(0).is_err());
        assert!(RateLimitNamespaces::from_base(u32::MAX - 2).is_err());
    }

    #[test]
    fn deployment_secrets_reject_empty_or_malformed_values_before_worker_mutation() {
        let valid = || Secrets {
            jwt_secret: Some("jwt".into()),
            seal_key: Some("seal".into()),
            egress_gateway_key: Some("key-id:key".into()),
            cloudflare_api_token: Some("cloudflare".into()),
            email_api_token: None,
            delivery_attestation_key: Some("attestation".into()),
            disable_delivery_attestation: false,
            domain_probe_signer_manifest: None,
            route_reservation_keyring: None,
            release_evidence_config: None,
        };
        assert!(valid().validate().is_ok());

        let mut direct = valid();
        direct.egress_gateway_key = None;
        assert!(direct.validate().is_ok());

        let mut secrets = valid();
        secrets.jwt_secret = Some(String::new());
        assert!(secrets.validate().is_err());

        let mut secrets = valid();
        secrets.cloudflare_api_token = Some(String::new());
        assert!(secrets.validate().is_err());

        let mut secrets = valid();
        secrets.delivery_attestation_key = Some(String::new());
        assert!(secrets.validate().is_err());

        let mut secrets = valid();
        secrets.disable_delivery_attestation = true;
        assert!(secrets.validate().is_err());

        let mut secrets = valid();
        secrets.route_reservation_keyring = Some("not-json".into());
        assert!(secrets.validate().is_err());

        let mut secrets = valid();
        secrets.release_evidence_config = Some("not-json".into());
        assert!(secrets.validate().is_err());
    }

    #[tokio::test]
    async fn deploy_staging_creates_a_nested_bootstrap_directory() {
        let root = tempfile::tempdir().unwrap();
        let dist = root.path().join("dist");
        tokio::fs::create_dir_all(&dist).await.unwrap();
        tokio::fs::write(dist.join("shim.mjs"), b"export default {}")
            .await
            .unwrap();
        tokio::fs::write(dist.join("index.wasm"), b"wasm")
            .await
            .unwrap();
        let assets = Assets {
            dist_dir: dist,
            worker_only_dist_dir: None,
            assets_dir: None,
            wrangler: vec!["wrangler".into()],
        };
        let cfg = sample_deploy_config();
        let nested = root.path().join("deploy/direct-bootstrap");
        let config = stage_deploy(&assets, &cfg, &nested).await.unwrap();

        assert_eq!(config, nested.join("wrangler.toml"));
        assert_eq!(
            tokio::fs::read(nested.join("shim.mjs")).await.unwrap(),
            b"export default {}"
        );
        assert_eq!(
            tokio::fs::read(nested.join("index.wasm")).await.unwrap(),
            b"wasm"
        );
        assert!(tokio::fs::read_to_string(config).await.is_ok());
    }

    #[test]
    fn gateway_challenge_freshness_rejects_future_and_stale_evidence() {
        assert!(require_fresh_challenge_timestamp(101, 100).is_err());
        assert!(require_fresh_challenge_timestamp(39, 100).is_err());
        assert!(require_fresh_challenge_timestamp(40, 100).is_ok());
        assert!(require_fresh_challenge_timestamp(100, 100).is_ok());
    }

    #[test]
    fn recovery_responses_are_closed_and_identity_bound() {
        let bookmark = serde_json::json!({
            "schema_version": "aos.hub.worker-recovery-bookmark/v1",
            "database_instance": "hub-v2",
            "deployment_id": "deployment-1",
            "bookmark": "0000007b-0000b26e",
            "requested_timestamp_ms": null,
            "captured_at_ms": 1_788_541_200_000_u64,
        });
        assert!(
            validate_recovery_response(&bookmark, "aos.hub.worker-recovery-bookmark/v1").is_ok()
        );

        let mut missing_identity = bookmark.clone();
        missing_identity["deployment_id"] = serde_json::Value::String(String::new());
        assert!(validate_recovery_response(
            &missing_identity,
            "aos.hub.worker-recovery-bookmark/v1"
        )
        .is_err());

        let mut unexpected_field = bookmark.clone();
        unexpected_field["untrusted"] = serde_json::Value::Bool(true);
        assert!(validate_recovery_response(
            &unexpected_field,
            "aos.hub.worker-recovery-bookmark/v1"
        )
        .is_err());

        let restore = serde_json::json!({
            "schema_version": "aos.hub.worker-recovery-restore/v1",
            "database_instance": "hub-v2",
            "deployment_id": "deployment-1",
            "restore_bookmark": "0000007b-0000b26e",
            "undo_bookmark": "0000007c-0000b270",
            "restart_required": true,
        });
        assert!(validate_recovery_response(&restore, "aos.hub.worker-recovery-restore/v1").is_ok());

        let mut no_restart = restore;
        no_restart["restart_required"] = serde_json::Value::Bool(false);
        assert!(
            validate_recovery_response(&no_restart, "aos.hub.worker-recovery-restore/v1").is_err()
        );

        assert!(require_recovery_match(&bookmark, "deployment_id", "deployment-1").is_ok());
        assert!(require_recovery_match(&bookmark, "deployment_id", "deployment-2").is_err());
    }
}
