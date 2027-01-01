//! Daemon-free OCI registry pull/push transfers and atomic local installation.

use std::env;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use aos_cli_ui::output::{OutputMode, Printer};
use aos_nix::NixRunner;
use aos_oci::{
    ArtifactFormat, PlatformSelector, PullOptions, PushOptions, RegistryClient, RegistryReference,
    prepare_layout, write_docker_archive, write_oci_archive, write_oci_layout,
};
use aos_oci_types::{ManifestReference, RepositoryName};
use serde_json::json;
use tokio_util::sync::CancellationToken;

use crate::cli::ContainerFormat;
use crate::error::CliError;

use super::OUTPUT_SCHEMA;
use super::definition::{build_local, parse_platform, validate_definition_name};
use super::{cancellation_on_signal, finish_reporter, progress_reporter};

/// Request parameters for `aos container pull`.
pub(super) struct ContainerPullRequest<'a> {
    pub reference: &'a str,
    pub platform: Option<&'a str>,
    pub format: ContainerFormat,
    pub output: Option<&'a Path>,
    pub force: bool,
    pub hub: Option<&'a str>,
    pub token: Option<&'a str>,
}

/// Request parameters for `aos container push`.
pub(super) struct ContainerPushRequest<'a> {
    pub source: &'a str,
    pub reference: &'a str,
    pub platform: Option<&'a str>,
    pub mount_from: &'a [String],
    pub hub: Option<&'a str>,
    pub token: Option<&'a str>,
    pub direct: &'a crate::cli::DirectUploadArgs,
    pub verbose: u8,
}

/// Request parameters for pushing a verified local OCI layout directory.
pub(super) struct PushLayoutRequest<'a> {
    pub source: &'a Path,
    pub reference: &'a RegistryReference,
    pub platform: PlatformSelector,
    pub mount_from: &'a [RepositoryName],
    pub hub: Option<&'a str>,
    pub token: Option<&'a str>,
    pub direct: &'a crate::cli::DirectUploadArgs,
}

pub(super) async fn pull(request: ContainerPullRequest<'_>, printer: &Printer) -> Result<()> {
    let ContainerPullRequest {
        reference,
        platform,
        format,
        output,
        force,
        hub,
        token,
    } = request;
    let reference = parse_registry_reference(reference)?;
    let selector = parse_platform(platform)?;
    let format = ArtifactFormat::from(format);
    let output = output
        .map(Path::to_path_buf)
        .unwrap_or_else(|| default_pull_output(&reference, format));
    let prepared_output = prepare_pull_output(&output, format, force)?;

    let partial_layout = sibling_partial_layout(prepared_output.path(), &reference, &selector)?;
    let verified = pull_layout(
        &reference,
        partial_layout.clone(),
        selector.clone(),
        hub,
        token,
        printer,
    )
    .await?;
    match format {
        ArtifactFormat::OciLayout => {
            install_verified_layout(&partial_layout, &prepared_output)?;
        }
        ArtifactFormat::OciArchive => {
            write_pulled_archive(&prepared_output, |staging| {
                write_oci_archive(&partial_layout, staging)
            })?;
        }
        ArtifactFormat::DockerArchive => {
            let repository_tags = match reference.manifest_reference() {
                ManifestReference::Tag(_) => vec![reference.to_string()],
                ManifestReference::Digest(_) => Vec::new(),
            };
            write_pulled_archive(&prepared_output, |staging| {
                write_docker_archive(&partial_layout, staging, Some(&selector), &repository_tags)
                    .map(|_| ())
            })?;
        }
    }

    let response = json!({
        "schema": OUTPUT_SCHEMA,
        "operation": "pull",
        "reference": reference.to_string(),
        "platform": selector,
        "format": format,
        "output": output,
        "index_digest": verified.index_digest,
        "manifest_digest": verified.manifest.digest,
    });
    if !printer.json_if_active(&response) {
        printer.success(&format!("Pulled {} -> {}", reference, output.display()));
    }
    Ok(())
}

pub(super) async fn push(request: ContainerPushRequest<'_>, printer: &Printer) -> Result<()> {
    let ContainerPushRequest {
        source,
        reference,
        platform,
        mount_from,
        hub,
        token,
        direct,
        verbose,
    } = request;
    let reference = parse_registry_reference(reference)?;
    let selector = parse_platform(platform)?;
    let mount_from = parse_mount_sources(mount_from, &reference)?;
    let source_path = Path::new(source);
    if source_path.exists() {
        let prepared = prepare_layout(source_path)?;
        let published = push_layout(
            PushLayoutRequest {
                source: prepared.root(),
                reference: &reference,
                platform: selector,
                mount_from: &mount_from,
                hub,
                token,
                direct,
            },
            printer,
        )
        .await?;
        return render_push_result(source, &reference, &published, printer);
    }

    validate_definition_name(source)
        .with_context(|| "push source is neither an existing OCI artifact nor a definition name")?;
    let nix = NixRunner::new(verbose, printer.mode() == OutputMode::Quiet)?;
    let produced = build_local(
        &nix,
        source,
        &selector,
        ArtifactFormat::OciLayout,
        None,
        printer,
    )?;
    let published = push_layout(
        PushLayoutRequest {
            source: &produced.store_path,
            reference: &reference,
            platform: selector,
            mount_from: &mount_from,
            hub,
            token,
            direct,
        },
        printer,
    )
    .await?;
    render_push_result(source, &reference, &published, printer)
}

pub(super) async fn pull_layout(
    reference: &RegistryReference,
    destination: PathBuf,
    platform: PlatformSelector,
    hub: Option<&str>,
    token: Option<&str>,
    printer: &Printer,
) -> Result<aos_oci::VerifiedImage> {
    let client = registry_client(reference, hub, token)?;
    let cancellation = CancellationToken::new();
    let signal = cancellation_on_signal(cancellation.clone());
    let (events, reporter) = progress_reporter(printer, "Pulling");
    let options = PullOptions {
        destination,
        platform,
        cancellation,
        events,
    };
    let result = client.pull(reference, &options).await;
    drop(options);
    finish_reporter(reporter).await?;
    signal.abort();
    result
}

pub(super) async fn push_layout(
    request: PushLayoutRequest<'_>,
    printer: &Printer,
) -> Result<aos_oci::PushResult> {
    let PushLayoutRequest {
        source,
        reference,
        platform,
        mount_from,
        hub,
        token,
        direct,
    } = request;
    let client = push_registry_client(reference, hub, token, direct).await?;
    let cancellation = CancellationToken::new();
    let signal = cancellation_on_signal(cancellation.clone());
    let (events, reporter) = progress_reporter(printer, "Pushing");
    let options = PushOptions {
        source: source.to_path_buf(),
        platform: platform.clone(),
        state_directory: upload_state_directory(reference)?,
        chunk_bytes: 4 * 1024 * 1024,
        cancellation,
        events,
    };
    let result = client
        .push_with_mounts(reference, &options, mount_from)
        .await;
    drop(options);
    finish_reporter(reporter).await?;
    signal.abort();
    result
}

async fn push_registry_client(
    reference: &RegistryReference,
    hub: Option<&str>,
    token: Option<&str>,
    direct: &crate::cli::DirectUploadArgs,
) -> Result<RegistryClient> {
    let (registry_origin, explicit_control_hub) = split_transfer_origins(reference, hub)?;
    let client = registry_client(reference, hub, token)?;
    #[cfg(unix)]
    let client = {
        let explicit_oci_token = token.filter(|value| !value.is_empty());
        let explicit_hub_env_token = env::var("AOS_HUB_TOKEN")
            .ok()
            .filter(|value| !value.is_empty());
        let active_origin = crate::commands::auth::list_profiles()
            .ok()
            .and_then(|inventory| inventory.active_origin);
        let direct_control = resolve_push_direct_control(
            &registry_origin,
            reference.repository().as_str(),
            explicit_control_hub.as_deref(),
            active_origin.as_deref(),
            explicit_oci_token,
            explicit_hub_env_token.as_deref(),
        )
        .await?;

        let mut direct_options = direct.options();
        if direct_options.authentication.is_none()
            && let Some((_, control_token)) = &direct_control
        {
            direct_options.authentication = Some(std::sync::Arc::new(TransferHubDirectAuth {
                explicit_token: control_token.clone(),
            }));
        }
        let mut client = client.with_direct_upload_options(direct_options);
        if let Some((control_origin, _)) = direct_control {
            client = client.with_direct_control_origin(&control_origin, None)?;
        }
        client
    };
    #[cfg(not(unix))]
    let _ = (direct, registry_origin, explicit_control_hub);
    Ok(client)
}

/// Resolves the verified Hub direct-upload control origin and optional Hub
/// token for `aos container push`.
///
/// Security invariants:
/// - Never forwards an explicit OCI token (`--token`, `AOS_OCI_TOKEN`,
///   `AOS_REGISTRY_TOKEN`, `AOS_TOKEN`) to an implicit active Hub profile or a
///   separate-origin Hub control plane.
/// - Never attaches a separate-origin `--hub` / `AOS_HUB` as
///   `direct_control_origin` unless that Hub confirms `registry_origin` is an
///   advertised `oci_distribution_origin`.
/// - Skips implicit active-profile Hub probing whenever the caller supplied an
///   explicit OCI token with no explicit Hub origin.
#[cfg(unix)]
async fn resolve_push_direct_control(
    registry_origin: &str,
    repository: &str,
    explicit_control_hub: Option<&str>,
    active_origin: Option<&str>,
    explicit_oci_token: Option<&str>,
    explicit_hub_env_token: Option<&str>,
) -> Result<Option<(String, Option<String>)>> {
    if let Some(control_hub) = explicit_control_hub {
        if same_http_origin(registry_origin, control_hub).unwrap_or(false) {
            let same_origin_token = explicit_oci_token
                .or(explicit_hub_env_token)
                .map(str::to_owned);
            return Ok(Some((control_hub.to_owned(), same_origin_token)));
        }
        // Separate-origin `--hub` / `AOS_HUB`: probe ONLY with Hub credentials
        // (`AOS_HUB_TOKEN` or stored profile for `control_hub`), never with an
        // explicit OCI token that may belong to a third-party registry.
        let owned = resolve_verified_hub_token_for_oci_origin(
            registry_origin,
            control_hub,
            repository,
            explicit_hub_env_token,
        )
        .await
        .ok()
        .flatten()
        .is_some();
        return Ok(owned.then(|| {
            (
                control_hub.to_owned(),
                explicit_hub_env_token.map(str::to_owned),
            )
        }));
    }

    // When the caller provided an explicit OCI token and no Hub origin, do not
    // probe an unrelated active Hub profile.
    if explicit_oci_token.is_some() {
        return Ok(None);
    }

    let Some(active_origin) = active_origin else {
        return Ok(None);
    };
    let owned =
        resolve_verified_hub_token_for_oci_origin(registry_origin, active_origin, repository, None)
            .await
            .ok()
            .flatten()
            .is_some();
    Ok(owned.then(|| (active_origin.to_owned(), None)))
}

#[cfg(unix)]
struct TransferHubDirectAuth {
    explicit_token: Option<String>,
}

#[cfg(unix)]
impl std::fmt::Debug for TransferHubDirectAuth {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("TransferHubDirectAuth([redacted])")
    }
}

#[cfg(unix)]
#[async_trait::async_trait]
impl aos_hub_client::DirectHubAuthentication for TransferHubDirectAuth {
    async fn authenticate(
        &self,
        canonical_hub: &str,
    ) -> Result<aos_hub_client::HubClient, aos_transfer::direct_upload::DirectClientError> {
        crate::commands::auth::resolve_hub_client(
            Some(canonical_hub),
            self.explicit_token.as_deref(),
        )
        .await
        .map_err(|_| aos_transfer::direct_upload::DirectClientError::Denied)
    }
}

/// Separates the OCI Distribution origin from an optional Hub control-plane
/// origin when `--hub` / `--registry-origin` points at a split Hub host.
fn split_transfer_origins(
    reference: &RegistryReference,
    hub: Option<&str>,
) -> Result<(String, Option<String>)> {
    let env_hub = env::var("AOS_HUB").ok().filter(|value| !value.is_empty());
    let hub_matches_reference =
        hub.is_some_and(|origin| origin_matches_reference(origin, reference));
    let registry_origin = if hub_matches_reference {
        hub.unwrap_or_default().to_owned()
    } else {
        reference.default_origin()?.to_string()
    };
    let control_hub = if hub.is_some() && !hub_matches_reference {
        hub.map(str::to_owned)
    } else {
        env_hub.or_else(|| hub.map(str::to_owned))
    };
    Ok((registry_origin, control_hub))
}

fn origin_matches_reference(origin: &str, reference: &RegistryReference) -> bool {
    let Ok(parsed) = url::Url::parse(origin) else {
        return false;
    };
    let Some(host) = parsed.host() else {
        return false;
    };
    let rendered = match host {
        url::Host::Ipv6(address) => format!("[{address}]"),
        url::Host::Ipv4(address) => address.to_string(),
        url::Host::Domain(domain) => domain.to_ascii_lowercase(),
    };
    let authority = match parsed.port() {
        Some(port) => format!("{rendered}:{port}"),
        None => rendered,
    };
    authority == reference.authority()
}

pub(super) fn render_push_result(
    source_label: &str,
    reference: &RegistryReference,
    published: &aos_oci::PushResult,
    printer: &Printer,
) -> Result<()> {
    let response = json!({
        "schema": OUTPUT_SCHEMA,
        "operation": "push",
        "source": source_label,
        "reference": reference.to_string(),
        "platform": published.image.platform,
        "index_digest": published.published_index_digest,
        "manifest_digest": published.image.manifest.digest,
    });
    if !printer.json_if_active(&response) {
        printer.success(&format!("Pushed {source_label} -> {reference}"));
    }
    Ok(())
}

/// Splits a destination repository into its Hub-local name and the registry
/// namespace it travels under.
///
/// Instance-owned OCI routes serve a registry's repositories beneath the
/// registry slug, so `acme/containers/aos` pushed to registry `acme/containers`
/// is the Hub repository `aos` in the `acme/containers` namespace. A
/// destination outside the slug is the registry-local name itself.
pub(super) fn split_registry_namespace<'a>(
    repository: &RepositoryName,
    registry: &'a str,
) -> (RepositoryName, Option<&'a str>) {
    let local = repository
        .as_str()
        .strip_prefix(registry)
        .and_then(|rest| rest.strip_prefix('/'))
        .and_then(|rest| RepositoryName::parse(rest).ok());
    match local {
        Some(local) => (local, Some(registry)),
        None => (repository.clone(), None),
    }
}

pub(super) fn parse_mount_sources(
    values: &[String],
    reference: &RegistryReference,
) -> Result<Vec<RepositoryName>> {
    let mut sources = values
        .iter()
        .map(|value| {
            RepositoryName::parse(value).map_err(|err| {
                CliError::invalid_argument(format!(
                    "invalid --mount-from repository '{value}': {err}"
                ))
            })
        })
        .collect::<Result<Vec<_>>>()?;
    sources.retain(|source| source != reference.repository());
    sources.sort_by(|left, right| left.as_str().cmp(right.as_str()));
    sources.dedup();
    Ok(sources)
}

pub(super) fn parse_registry_reference(raw: &str) -> Result<RegistryReference> {
    RegistryReference::parse(raw).map_err(|err| {
        CliError::invalid_argument(format!("invalid container reference '{raw}': {err}"))
    })
}

pub(super) fn registry_client(
    reference: &RegistryReference,
    hub: Option<&str>,
    token: Option<&str>,
) -> Result<RegistryClient> {
    let (origin, control_hub) = split_transfer_origins(reference, hub)?;
    if let Some(token) = token.filter(|value| !value.is_empty()) {
        return RegistryClient::new(reference, Some(&origin), Some(token.to_owned()));
    }
    let profile_origin = origin.clone();
    let repository = reference.repository().as_str().to_owned();
    RegistryClient::with_credential_provider(reference, Some(&origin), move || {
        let oci_origin = profile_origin.clone();
        let explicit_hub = control_hub.clone();
        let repository = repository.clone();
        async move {
            crate::commands::auth::prepare_registry_profile(&oci_origin).await?;
            let (_, direct_token) = crate::commands::auth::resolve_registry_access(
                Some(&oci_origin),
                None,
                &oci_origin,
            )?;
            if direct_token.is_some() {
                return Ok(direct_token);
            }

            // When no profile is keyed directly on the OCI host, fall back to
            // `--hub` / `AOS_HUB` or the active Hub profile ONLY after that Hub
            // confirms `oci_origin` matches one of its advertised
            // `oci_distribution_origin` routes. Never send a Hub token to an
            // untrusted third-party registry.
            let candidate_hub = match explicit_hub {
                Some(origin) => Some((origin, true)),
                None => crate::commands::auth::list_profiles()
                    .ok()
                    .and_then(|inventory| inventory.active_origin)
                    .map(|origin| (origin, false)),
            };
            let Some((hub_origin, is_explicit)) = candidate_hub else {
                return Ok(None);
            };
            match resolve_verified_hub_token_for_oci_origin(
                &oci_origin,
                &hub_origin,
                &repository,
                None,
            )
            .await
            {
                Ok(token) => Ok(token),
                Err(error) if is_explicit => Err(error),
                Err(_) => Ok(None),
            }
        }
    })
}

/// Resolves an authenticated Hub token for `hub_origin` and returns it ONLY if
/// that Hub owns `oci_origin` (either same origin or advertised as a registry's
/// `oci_distribution_origin`).
async fn resolve_verified_hub_token_for_oci_origin(
    oci_origin: &str,
    hub_origin: &str,
    repository: &str,
    explicit_token: Option<&str>,
) -> Result<Option<String>> {
    let _ = aos_http::url::validate_base_url(hub_origin, true)
        .context("validating Hub control origin")?;
    let token = match explicit_token.filter(|value| !value.is_empty()) {
        Some(token) => token.to_owned(),
        None => {
            crate::commands::auth::prepare_registry_profile(hub_origin).await?;
            let (_, token) =
                crate::commands::auth::resolve_registry_access(Some(hub_origin), None, hub_origin)?;
            let Some(token) = token else {
                return Ok(None);
            };
            token
        }
    };
    let hub_client = aos_hub_client::HubClient::connect_with_token(hub_origin, &token)?;
    if hub_owns_oci_origin(&hub_client, hub_origin, oci_origin, repository).await? {
        Ok(Some(token))
    } else {
        Ok(None)
    }
}

/// Returns whether an authenticated Hub owns `oci_origin` as its own origin or
/// as an advertised `oci_distribution_origin` on any readable registry.
async fn hub_owns_oci_origin(
    hub_client: &aos_hub_client::HubClient,
    hub_origin: &str,
    oci_origin: &str,
    repository: &str,
) -> Result<bool> {
    if same_http_origin(oci_origin, hub_origin)? {
        return Ok(true);
    }

    // Fast path for instance-namespaced repositories (`<org>/<registry>/<repo>`):
    // query `GetRegistry` on the leading two path segments before paginating
    // `ListRegistries`.
    let segments: Vec<&str> = repository.split('/').collect();
    if segments.len() >= 3 {
        let candidate_slug = format!("{}/{}", segments[0], segments[1]);
        if let Ok(response) = hub_client
            .call_topology(
                aos_hub_client::hub_rpc::GetRegistry,
                &aos_hub_api::GetRegistryRequest {
                    slug: candidate_slug,
                },
            )
            .await
            && let Some(registry) = response.registry
            && !registry.oci_distribution_origin.is_empty()
            && same_http_origin(oci_origin, &registry.oci_distribution_origin)?
        {
            return Ok(true);
        }
    }

    const MAX_REGISTRY_PAGES: usize = 32;
    let mut page_token = String::new();
    let mut seen_tokens = std::collections::BTreeSet::new();
    for _ in 0..MAX_REGISTRY_PAGES {
        let page = hub_client
            .call_topology(
                aos_hub_client::hub_rpc::ListRegistries,
                &aos_hub_api::ListRegistriesRequest {
                    page_size: 200,
                    page_token: page_token.clone(),
                },
            )
            .await?;
        for registry in &page.registries {
            if !registry.oci_distribution_origin.is_empty()
                && same_http_origin(oci_origin, &registry.oci_distribution_origin)?
            {
                return Ok(true);
            }
        }
        if page.next_page_token.is_empty()
            || page.registries.is_empty()
            || !seen_tokens.insert(page.next_page_token.clone())
        {
            break;
        }
        page_token = page.next_page_token;
    }
    Ok(false)
}

pub(super) fn same_http_origin(left: &str, right: &str) -> Result<bool> {
    let left = aos_http::url::validate_base_url(left, true)
        .context("validating OCI Distribution origin")?;
    let right =
        aos_http::url::validate_base_url(right, true).context("validating Hub control origin")?;
    Ok(left.scheme() == right.scheme()
        && left.host() == right.host()
        && left.port_or_known_default() == right.port_or_known_default())
}

pub(super) fn default_pull_output(
    reference: &RegistryReference,
    format: ArtifactFormat,
) -> PathBuf {
    let base = reference
        .repository()
        .as_str()
        .rsplit('/')
        .next()
        .unwrap_or("image");
    match format {
        ArtifactFormat::OciLayout => PathBuf::from(format!("{base}.oci")),
        ArtifactFormat::OciArchive => PathBuf::from(format!("{base}.oci.tar")),
        ArtifactFormat::DockerArchive => PathBuf::from(format!("{base}.docker.tar")),
    }
}

pub(super) struct PreparedPullOutput {
    path: PathBuf,
    parent: File,
    name: OsString,
    existing: Option<File>,
    format: ArtifactFormat,
}

impl PreparedPullOutput {
    fn path(&self) -> &Path {
        &self.path
    }

    pub(super) fn install(&self, staging: &Path) -> Result<()> {
        let staging_relative = staging
            .strip_prefix(
                self.path
                    .parent()
                    .context("pull destination lacks a parent")?,
            )
            .context("pull staging path escaped its output directory")?;
        let flags = if self.existing.is_some() {
            rustix::fs::RenameFlags::EXCHANGE
        } else {
            rustix::fs::RenameFlags::NOREPLACE
        };
        rustix::fs::renameat_with(
            &self.parent,
            staging_relative,
            &self.parent,
            &self.name,
            flags,
        )
        .context("installing pulled artifact atomically")?;

        if let Some(existing) = &self.existing {
            let verified_displaced = (|| -> Result<()> {
                let displaced =
                    open_output_at(&self.parent, staging_relative.as_os_str(), self.format)?
                        .context("replaced pull destination disappeared")?;
                ensure!(
                    same_file(existing, &displaced)?,
                    "pull destination identity changed before replacement"
                );
                Ok(())
            })();
            if let Err(error) = verified_displaced {
                rustix::fs::renameat_with(
                    &self.parent,
                    staging_relative,
                    &self.parent,
                    &self.name,
                    rustix::fs::RenameFlags::EXCHANGE,
                )
                .context("restoring pull destination after an identity race")?;
                return Err(error);
            }
            match self.format {
                ArtifactFormat::OciLayout => fs::remove_dir_all(staging),
                ArtifactFormat::OciArchive | ArtifactFormat::DockerArchive => {
                    fs::remove_file(staging)
                }
            }
            .context("removing replaced pull destination")?;
        }
        rustix::fs::fsync(&self.parent).context("syncing pull output directory")?;
        Ok(())
    }
}

pub(super) fn prepare_pull_output(
    output: &Path,
    format: ArtifactFormat,
    force: bool,
) -> Result<PreparedPullOutput> {
    let parent_path =
        fs::canonicalize(output_parent(output)).context("resolving pull output parent")?;
    let name = output
        .file_name()
        .context("pull destination lacks a file name")?
        .to_os_string();
    let parent = File::from(
        rustix::fs::open(
            &parent_path,
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::DIRECTORY
                | rustix::fs::OFlags::CLOEXEC
                | rustix::fs::OFlags::NOFOLLOW,
            rustix::fs::Mode::empty(),
        )
        .context("opening pull output parent")?,
    );
    let existing = open_output_at(&parent, &name, format)?;
    ensure!(
        existing.is_none() || force,
        "destination {} already exists; pass --force to replace it",
        output.display()
    );
    Ok(PreparedPullOutput {
        path: parent_path.join(&name),
        parent,
        name,
        existing,
        format,
    })
}

fn open_output_at(parent: &File, name: &OsStr, format: ArtifactFormat) -> Result<Option<File>> {
    let mut flags =
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::CLOEXEC | rustix::fs::OFlags::NOFOLLOW;
    if format == ArtifactFormat::OciLayout {
        flags |= rustix::fs::OFlags::DIRECTORY;
    }
    let descriptor = match rustix::fs::openat(parent, name, flags, rustix::fs::Mode::empty()) {
        Ok(descriptor) => descriptor,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(error) => {
            return Err(error).context("opening pull destination without following links");
        }
    };
    let file = File::from(descriptor);
    let metadata = file.metadata()?;
    ensure!(
        match format {
            ArtifactFormat::OciLayout => metadata.is_dir(),
            ArtifactFormat::OciArchive | ArtifactFormat::DockerArchive => metadata.is_file(),
        },
        "existing destination has the wrong artifact type"
    );
    #[cfg(unix)]
    if metadata.is_file() {
        use std::os::unix::fs::MetadataExt as _;
        ensure!(
            metadata.nlink() == 1,
            "existing archive destination must not be hard-linked"
        );
    }
    Ok(Some(file))
}

fn same_file(expected: &File, actual: &File) -> Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let expected = expected.metadata()?;
        let actual = actual.metadata()?;
        Ok(expected.dev() == actual.dev()
            && expected.ino() == actual.ino()
            && (!expected.is_file() || actual.nlink() == 1))
    }
    #[cfg(not(unix))]
    Ok(expected.metadata()?.len() == actual.metadata()?.len())
}

pub(super) fn sibling_partial_layout(
    output: &Path,
    reference: &RegistryReference,
    platform: &PlatformSelector,
) -> Result<PathBuf> {
    let name = output
        .file_name()
        .and_then(|name| name.to_str())
        .context("archive output file name is not UTF-8")?;
    let mut hasher = sha2::Sha256::new();
    use sha2::Digest as _;
    hasher.update(reference.to_string().as_bytes());
    hasher.update(b"\0");
    hasher.update(platform.to_string().as_bytes());
    let identity = hex::encode(hasher.finalize());
    Ok(output.with_file_name(format!(".{name}.aos-oci-pull-{}", &identity[..16])))
}

pub(super) fn install_verified_layout(source: &Path, output: &PreparedPullOutput) -> Result<()> {
    let parent = output
        .path
        .parent()
        .context("OCI layout output lacks a parent")?;
    let staging = tempfile::Builder::new()
        .prefix(".aos-oci-layout-")
        .tempdir_in(parent)
        .context("creating OCI layout staging directory")?;
    write_oci_layout(source, staging.path())?;
    let staging_path = staging.keep();
    output.install(&staging_path)
}

pub(super) fn write_pulled_archive(
    output: &PreparedPullOutput,
    write: impl FnOnce(&Path) -> Result<()>,
) -> Result<()> {
    let parent = output
        .path
        .parent()
        .context("archive output lacks a parent")?;
    let staging = tempfile::Builder::new()
        .prefix(".aos-oci-archive-")
        .tempdir_in(parent)
        .context("creating archive staging directory")?;
    let artifact = staging.path().join("artifact");
    write(&artifact)?;
    let staging = staging.keep();
    let artifact = staging.join("artifact");
    output.install(&artifact)?;
    fs::remove_dir(&staging).context("removing empty archive staging directory")
}

pub(super) fn upload_state_directory(reference: &RegistryReference) -> Result<PathBuf> {
    let cache = if let Some(path) = env::var_os("XDG_CACHE_HOME") {
        PathBuf::from(path)
    } else if let Some(home) = env::var_os("HOME") {
        PathBuf::from(home).join(".cache")
    } else {
        bail!("HOME or XDG_CACHE_HOME is required for resumable upload state");
    };
    let mut hasher = sha2::Sha256::new();
    use sha2::Digest as _;
    hasher.update(reference.authority().as_bytes());
    hasher.update(b"\0");
    hasher.update(reference.repository().as_str().as_bytes());
    Ok(cache
        .join("aos/oci/uploads")
        .join(hex::encode(hasher.finalize())))
}

pub(super) fn output_parent(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn origin_matches_reference_distinguishes_same_and_split_hub_origins() {
        let cdn_ref =
            RegistryReference::parse("cdn.example.test/aos:latest").expect("parse cdn ref");
        assert!(origin_matches_reference(
            "https://cdn.example.test",
            &cdn_ref
        ));
        assert!(origin_matches_reference(
            "https://CDN.EXAMPLE.TEST/",
            &cdn_ref
        ));
        assert!(!origin_matches_reference(
            "https://hub.example.test",
            &cdn_ref
        ));

        let loopback_ref =
            RegistryReference::parse("127.0.0.1:8080/aos:latest").expect("parse loopback ref");
        assert!(origin_matches_reference(
            "http://127.0.0.1:8080",
            &loopback_ref
        ));
        assert!(!origin_matches_reference(
            "http://127.0.0.1:9090",
            &loopback_ref
        ));
    }

    #[test]
    fn split_transfer_origins_keeps_reference_origin_when_hub_flag_names_control_plane() {
        let cdn_ref =
            RegistryReference::parse("cdn.example.test/andyl/main/aos:latest").expect("parse ref");
        let (oci_origin, control_hub) =
            split_transfer_origins(&cdn_ref, Some("https://hub.example.test")).expect("split");
        assert_eq!(oci_origin, "https://cdn.example.test/");
        assert_eq!(control_hub.as_deref(), Some("https://hub.example.test"));

        let loopback_ref =
            RegistryReference::parse("127.0.0.1:8080/aos:latest").expect("parse loopback ref");
        let (oci_origin, _) =
            split_transfer_origins(&loopback_ref, Some("http://127.0.0.1:8080")).expect("split");
        assert_eq!(oci_origin, "http://127.0.0.1:8080");
    }

    #[tokio::test]
    async fn hub_owns_oci_origin_matches_advertised_origin_and_rejects_untrusted_third_parties() {
        use aos_http::test_server::{TestHttpServer, TestResponse};
        use aos_hub_api::{GetRegistryResponse, ListRegistriesResponse, Registry};

        let server = TestHttpServer::serve_handler(|request| {
            if request.target == "/aos.hub.v1.RegistryService/GetRegistry" {
                let body: serde_json::Value =
                    serde_json::from_slice(&request.body).unwrap_or_default();
                if body.get("slug").and_then(|v| v.as_str()) == Some("andyl/main") {
                    return TestResponse::json(
                        200,
                        &GetRegistryResponse {
                            registry: Some(Registry {
                                slug: "andyl/main".into(),
                                oci_distribution_origin: "https://cdn.hub.example".into(),
                                oci_repository_namespace: "andyl/main".into(),
                                ..Default::default()
                            }),
                        },
                    )
                    .expect("json");
                }
                return TestResponse::status(404, "Not Found", b"{}".to_vec());
            }
            if request.target == "/aos.hub.v1.RegistryService/ListRegistries" {
                return TestResponse::json(
                    200,
                    &ListRegistriesResponse {
                        registries: vec![Registry {
                            slug: "andyl/main".into(),
                            oci_distribution_origin: "https://cdn.hub.example".into(),
                            oci_repository_namespace: "andyl/main".into(),
                            ..Default::default()
                        }],
                        next_page_token: String::new(),
                    },
                )
                .expect("json");
            }
            TestResponse::status(404, "Not Found", Vec::new())
        })
        .await
        .expect("start mock hub");

        let hub_origin = server.base_url();
        let hub_client = aos_hub_client::HubClient::connect_with_token(&hub_origin, "hub-token")
            .expect("hub client");

        // Fast path via GetRegistry on `<org>/<registry>/<repo>`.
        assert!(
            hub_owns_oci_origin(
                &hub_client,
                &hub_origin,
                "https://cdn.hub.example/",
                "andyl/main/aos"
            )
            .await
            .expect("fast path match")
        );
        // Fallback via ListRegistries for non-namespaced repository paths.
        assert!(
            hub_owns_oci_origin(
                &hub_client,
                &hub_origin,
                "https://CDN.HUB.EXAMPLE:443",
                "aos"
            )
            .await
            .expect("list fallback match")
        );
        // Untrusted third-party origin must be rejected so Hub tokens never leak.
        assert!(
            !hub_owns_oci_origin(
                &hub_client,
                &hub_origin,
                "https://ghcr.io",
                "andyl/main/aos"
            )
            .await
            .expect("third party rejected")
        );
        // Plaintext non-loopback HTTP scheme downgrade must be rejected.
        assert!(
            hub_owns_oci_origin(
                &hub_client,
                &hub_origin,
                "http://cdn.hub.example",
                "andyl/main/aos"
            )
            .await
            .is_err()
        );
    }

    #[test]
    fn same_http_origin_enforces_https_or_loopback_and_rejects_malformed_urls() {
        assert!(same_http_origin("https://hub.example:443/v2", "https://hub.example/").unwrap());
        assert!(same_http_origin("http://127.0.0.1:8080/", "http://127.0.0.1:8080").unwrap());
        assert!(!same_http_origin("http://127.0.0.1:8080", "https://127.0.0.1:8080").unwrap());

        for rejected in [
            "http://remote-hub.example",
            "ftp://hub.example",
            "https://user:pass@hub.example",
            "https://hub.example?query=1",
            "https://hub.example#fragment",
        ] {
            assert!(
                same_http_origin(rejected, "https://hub.example").is_err(),
                "expected origin {rejected:?} to be rejected"
            );
            assert!(
                same_http_origin(rejected, rejected).is_err(),
                "expected origin {rejected:?} to be rejected even against itself"
            );
        }
    }

    #[tokio::test]
    async fn resolve_verified_hub_token_rejects_plaintext_non_loopback_hub_origin() {
        let result = resolve_verified_hub_token_for_oci_origin(
            "https://cdn.hub.example",
            "http://remote-hub.example",
            "andyl/main/aos",
            Some("secret-token"),
        )
        .await;
        assert!(result.is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn third_party_push_never_leaks_explicit_oci_token_or_attaches_unrelated_hub_control() {
        use aos_http::test_server::{TestHttpServer, TestResponse};
        use aos_hub_api::{ListRegistriesResponse, Registry};
        use std::sync::{Arc, Mutex};

        let observed_auth = Arc::new(Mutex::new(Vec::<Option<String>>::new()));
        let observed_auth_server = Arc::clone(&observed_auth);
        let hub_server = TestHttpServer::serve_handler(move |request| {
            observed_auth_server
                .lock()
                .expect("lock")
                .push(request.header("authorization").map(str::to_owned));
            if request.target == "/aos.hub.v1.RegistryService/ListRegistries" {
                return TestResponse::json(
                    200,
                    &ListRegistriesResponse {
                        registries: vec![Registry {
                            slug: "andyl/main".into(),
                            oci_distribution_origin: "https://cdn.hub.example".into(),
                            oci_repository_namespace: "andyl/main".into(),
                            ..Default::default()
                        }],
                        next_page_token: String::new(),
                    },
                )
                .expect("json");
            }
            TestResponse::status(404, "Not Found", b"{}".to_vec())
        })
        .await
        .expect("start mock hub");

        // Case 1: Third-party `ghcr.io` push with explicit `--token` and an
        // implicit active Hub profile must NOT contact the Hub or forward the
        // third-party OCI token.
        let control = resolve_push_direct_control(
            "https://ghcr.io/",
            "org/app",
            None,
            Some(&hub_server.base_url()),
            Some("ghp_third_party_pat"),
            None,
        )
        .await
        .expect("resolve without hub");
        assert!(control.is_none());
        assert!(
            observed_auth.lock().expect("lock").is_empty(),
            "explicit OCI token push without --hub must never contact the active Hub"
        );

        // Case 2: Third-party `ghcr.io` push with `AOS_HUB` set and an explicit
        // OCI token must NOT forward the OCI token to the Hub and must NOT
        // attach `AOS_HUB` as `direct_control_origin` because the Hub does not
        // own `ghcr.io`.
        let control = resolve_push_direct_control(
            "https://ghcr.io/",
            "org/app",
            Some(&hub_server.base_url()),
            None,
            Some("ghp_third_party_pat"),
            Some("hub-only-token"),
        )
        .await
        .expect("resolve with unrelated AOS_HUB");
        assert!(
            control.is_none(),
            "unrelated AOS_HUB must not be attached as direct_control_origin for ghcr.io"
        );
        let auth_headers = observed_auth.lock().expect("lock").clone();
        assert!(!auth_headers.is_empty());
        assert!(
            auth_headers
                .iter()
                .all(|header| header.as_deref() == Some("Bearer hub-only-token")),
            "third-party OCI token must never be forwarded to AOS_HUB: {auth_headers:?}"
        );

        // Case 3: Split-origin push to the Hub's advertised `oci_distribution_origin`
        // verifies ownership and attaches `AOS_HUB` as `direct_control_origin`.
        let control = resolve_push_direct_control(
            "https://cdn.hub.example/",
            "andyl/main/aos",
            Some(&hub_server.base_url()),
            None,
            None,
            Some("hub-only-token"),
        )
        .await
        .expect("resolve owned split origin");
        assert_eq!(
            control,
            Some((hub_server.base_url(), Some("hub-only-token".to_owned())))
        );
    }

    #[test]
    fn oci_token_precedence_prefers_explicit_then_registry_token_then_legacy() {
        use crate::commands::auth::resolve_token_precedence;

        assert_eq!(
            resolve_token_precedence(Some("oci"), Some("registry"), Some("legacy")),
            Some("oci".to_owned())
        );
        assert_eq!(
            resolve_token_precedence(None, Some("registry"), Some("legacy")),
            Some("registry".to_owned())
        );
        assert_eq!(
            resolve_token_precedence(Some(""), Some(""), Some("legacy")),
            Some("legacy".to_owned())
        );
    }
}
