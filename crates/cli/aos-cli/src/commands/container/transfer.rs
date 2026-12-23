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
    let env_hub = env::var("AOS_HUB").ok().filter(|value| !value.is_empty());
    let hub_matches_reference =
        hub.is_some_and(|origin| origin_matches_reference(origin, reference));
    let registry_origin = if hub_matches_reference { hub } else { None };
    let direct_control_origin = if hub.is_some() && !hub_matches_reference {
        hub.map(str::to_owned)
    } else {
        env_hub.or_else(|| hub.map(str::to_owned))
    };

    let client = registry_client(reference, registry_origin, token)?;
    #[cfg(unix)]
    let client = {
        let mut client = client.with_direct_upload_options(direct.options());
        if let Some(control_origin) = direct_control_origin {
            let control_token = match crate::commands::auth::resolve_hub_token(token) {
                Some(token) => Some(token),
                None => {
                    let _ = crate::commands::auth::prepare_hub_access(Some(&control_origin), None)
                        .await;
                    crate::commands::auth::resolve_access(Some(&control_origin), None)
                        .ok()
                        .and_then(|(_, resolved)| resolved)
                }
            };
            client = client.with_direct_control_origin(&control_origin, control_token)?;
        }
        client
    };
    #[cfg(not(unix))]
    let _ = (direct, direct_control_origin);
    Ok(client)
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
    let default_origin = reference.default_origin()?.to_string();
    let origin = hub.unwrap_or(&default_origin).to_owned();
    if let Some(token) = token {
        return RegistryClient::new(reference, Some(&origin), Some(token.to_owned()));
    }
    let profile_origin = origin.clone();
    RegistryClient::with_credential_provider(reference, Some(&origin), move || {
        let origin = profile_origin.clone();
        async move {
            crate::commands::auth::prepare_registry_profile(&origin).await?;
            let (_, token) =
                crate::commands::auth::resolve_registry_access(Some(&origin), None, &origin)?;
            Ok(token)
        }
    })
}

pub(super) fn same_http_origin(left: &str, right: &str) -> Result<bool> {
    let left = url::Url::parse(left).context("parsing OCI Distribution origin")?;
    let right = url::Url::parse(right).context("parsing Hub control origin")?;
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
}
