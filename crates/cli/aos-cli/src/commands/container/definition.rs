//! Repository container definition listing, inspection, and Nix-driven builds.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use aos_cli_ui::output::{OutputMode, Printer};
use aos_nix::NixRunner;
use aos_oci::{ArtifactFormat, PlatformSelector};
use aos_oci_types::RepositoryName;
use serde_json::{Value, json};

use crate::cli::ContainerFormat;
use crate::error::CliError;

use super::OUTPUT_SCHEMA;
use super::transfer::output_parent;

pub(super) fn list(verbose: u8, printer: &Printer) -> Result<()> {
    let nix = NixRunner::new(verbose, printer.mode() == OutputMode::Quiet)?;
    let definitions = nix
        .eval_json("containerDefinitions")
        .context("evaluating container definitions")?;
    let object = definitions
        .as_object()
        .context("containerDefinitions did not evaluate to an object")?;
    let containers = object
        .iter()
        .map(|(name, definition)| {
            json!({
                "name": name,
                "platform": definition.get("platform"),
                "publication": definition.get("publication"),
            })
        })
        .collect::<Vec<_>>();
    let output = json!({
        "schema": OUTPUT_SCHEMA,
        "operation": "list",
        "containers": containers,
    });
    if printer.json_if_active(&output) {
        return Ok(());
    }
    printer.header("Container definitions");
    for name in object.keys() {
        printer.plain(name);
    }
    Ok(())
}

pub(super) fn show(name: &str, verbose: u8, printer: &Printer) -> Result<()> {
    validate_definition_name(name)?;
    let nix = NixRunner::new(verbose, printer.mode() == OutputMode::Quiet)?;
    let definition = nix
        .eval_json(&format!("containerDefinitions.{name}"))
        .with_context(|| format!("evaluating container definition '{name}'"))?;
    let output = json!({
        "schema": OUTPUT_SCHEMA,
        "operation": "show",
        "container": definition,
    });
    if printer.json_if_active(&output) {
        return Ok(());
    }
    printer.header(&format!("Container: {name}"));
    render_definition(printer, &definition);
    Ok(())
}

/// Options for building a repository container definition locally or remotely.
pub(super) struct ContainerBuildRequest<'a> {
    pub(super) name: &'a str,
    pub(super) platform: Option<&'a str>,
    pub(super) format: ContainerFormat,
    pub(super) output: Option<&'a Path>,
    pub(super) remote: Option<&'a str>,
    pub(super) view: &'a str,
    pub(super) token: Option<&'a str>,
    pub(super) verbose: u8,
}

pub(super) async fn build(
    request: ContainerBuildRequest<'_>,
    printer: &Printer,
) -> Result<()> {
    let ContainerBuildRequest {
        name,
        platform,
        format,
        output,
        remote,
        view,
        token,
        verbose,
    } = request;
    validate_definition_name(name)?;
    let selector = parse_platform(platform)?;
    let format = ArtifactFormat::from(format);
    let attr = build_attr(name, &selector, format)?;
    if remote.is_some() && output.is_some() {
        return Err(CliError::invalid_argument(
            "--output is unavailable for remote builds because the artifact remains in the remote store",
        ));
    }
    let nix = NixRunner::new(verbose, printer.mode() == OutputMode::Quiet)?;
    if let Some(remote) = remote {
        ensure_definition_platform(&nix, name, &selector)?;
        let remote_result = crate::commands::build::run_remote_attr(
            &nix,
            printer,
            &attr,
            &format!("container {name} ({selector}, {format})"),
            None,
            remote,
            view,
            token,
        )
        .await?;
        let response = json!({
            "schema": OUTPUT_SCHEMA,
            "operation": "build",
            "name": name,
            "platform": selector,
            "format": format,
            "remote": remote,
            "derivation": remote_result.derivation,
            "success": remote_result.success,
            "message": remote_result.message,
        });
        if printer.json_if_active(&response) {
            if !remote_result.success {
                return Err(crate::error::CliError::AlreadyReported { exit_code: 1 }.into());
            }
            return Ok(());
        }
        if !remote_result.success {
            let detail = remote_result
                .message
                .as_deref()
                .filter(|msg| !msg.is_empty())
                .unwrap_or("remote container build failed");
            bail!("remote container build failed for '{name}': {detail}");
        }
        return Ok(());
    }

    let output = output
        .map(Path::to_path_buf)
        .unwrap_or_else(|| default_build_output(name, format));
    let produced = build_local(&nix, name, &selector, format, Some(&output), printer)?;
    let response = json!({
        "schema": OUTPUT_SCHEMA,
        "operation": "build",
        "name": name,
        "platform": selector,
        "format": format,
        "output": output,
        "store_path": produced.store_path,
    });
    if !printer.json_if_active(&response) {
        printer.success(&format!("Built {name} -> {}", output.display()));
    }
    Ok(())
}


pub(super) struct BuildOutput {
    pub(super) store_path: PathBuf,
}

pub(super) fn build_local(
    nix: &NixRunner,
    name: &str,
    platform: &PlatformSelector,
    format: ArtifactFormat,
    output: Option<&Path>,
    printer: &Printer,
) -> Result<BuildOutput> {
    ensure_definition_platform(nix, name, platform)?;
    let attr = build_attr(name, platform, format)?;
    let activity = printer.activity(&format!("building {name} ({platform}, {format})"));
    let store_path = match format {
        ArtifactFormat::OciLayout => {
            let store_path = nix.build(&attr, None)?;
            let layout = if store_path.join("oci-layout").is_file() {
                store_path.clone()
            } else {
                store_path.join("layout")
            };
            ensure!(
                layout.join("oci-layout").is_file(),
                "built output does not contain an OCI layout"
            );
            if let Some(output) = output {
                atomic_symlink(&layout, output)?;
            }
            layout
        }
        ArtifactFormat::OciArchive | ArtifactFormat::DockerArchive => {
            let store_path = nix.build(&attr, None)?;
            if let Some(output) = output {
                let member = match format {
                    ArtifactFormat::OciArchive => "image.oci.tar",
                    ArtifactFormat::DockerArchive => "image.docker.tar",
                    ArtifactFormat::OciLayout => unreachable!(),
                };
                atomic_copy(&store_path.join(member), output)?;
            }
            store_path
        }
    };
    activity.finish_and_clear();
    Ok(BuildOutput { store_path })
}

pub(super) fn ensure_definition_platform(
    nix: &NixRunner,
    name: &str,
    platform: &PlatformSelector,
) -> Result<()> {
    let requested = aos_system(platform)?;
    let value = nix
        .eval_json(&format!("containerDefinitions.{name}.platform.aosSystem"))
        .with_context(|| format!("evaluating exported platform for container '{name}'"))?;
    ensure!(
        value.as_str() == Some(requested),
        "container '{name}' is exported only for {}, not {platform}",
        value.as_str().unwrap_or("an invalid platform")
    );
    Ok(())
}

pub(super) fn build_attr(name: &str, platform: &PlatformSelector, format: ArtifactFormat) -> Result<String> {
    validate_definition_name(name)?;
    let aos_system = aos_system(platform)?;
    let suffix = match format {
        ArtifactFormat::OciLayout | ArtifactFormat::OciArchive => "ociLayout",
        ArtifactFormat::DockerArchive => "dockerArchive",
    };
    Ok(format!(
        "containerImages.{name}.platforms.{aos_system}.{suffix}"
    ))
}

pub(super) fn aos_system(platform: &PlatformSelector) -> Result<&'static str> {
    if !(platform.os == "linux" && platform.variant.is_none()) {
        return Err(CliError::invalid_argument(
            "AOS container builds support linux/amd64 and linux/arm64",
        ));
    }
    match platform.architecture.as_str() {
        "amd64" => Ok("x86_64-linux"),
        "arm64" => Ok("aarch64-linux"),
        _ => Err(CliError::invalid_argument(
            "AOS container builds support linux/amd64 and linux/arm64",
        )),
    }
}

pub(super) fn parse_platform(value: Option<&str>) -> Result<PlatformSelector> {
    match value {
        Some(raw) => PlatformSelector::parse(raw).map_err(|err| {
            CliError::invalid_argument(format!("invalid --platform '{raw}': {err}"))
        }),
        None => Ok(PlatformSelector::native()),
    }
}

pub(super) fn validate_definition_name(name: &str) -> Result<()> {
    let parsed = RepositoryName::parse(name).map_err(|err| {
        CliError::invalid_argument(format!("invalid container definition name '{name}': {err}"))
    })?;
    if parsed.as_str().contains('/') {
        return Err(CliError::invalid_argument(
            "container definition names are one component",
        ));
    }
    Ok(())
}

fn render_definition(printer: &Printer, definition: &Value) {
    for key in [
        "name",
        "platform",
        "publication",
        "packageManagement",
        "budgets",
    ] {
        if let Some(value) = definition.get(key) {
            printer.kv(key, &compact_value(value));
        }
    }
}

fn compact_value(value: &Value) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| "null".to_string())
}

pub(super) fn default_build_output(name: &str, format: ArtifactFormat) -> PathBuf {
    match format {
        ArtifactFormat::OciLayout => PathBuf::from(format!("result-container-{name}")),
        ArtifactFormat::OciArchive => PathBuf::from(format!("{name}.oci.tar")),
        ArtifactFormat::DockerArchive => PathBuf::from(format!("{name}.docker.tar")),
    }
}


pub(super) fn atomic_copy(source: &Path, output: &Path) -> Result<()> {
    let parent = output_parent(output);
    ensure!(parent.is_dir(), "output parent does not exist");
    let mut temporary =
        tempfile::NamedTempFile::new_in(parent).context("creating temporary output")?;
    let mut input = fs::File::open(source)
        .with_context(|| format!("opening built artifact {}", source.display()))?;
    std::io::copy(&mut input, temporary.as_file_mut()).context("copying built artifact")?;
    temporary
        .as_file_mut()
        .sync_all()
        .context("syncing built artifact")?;
    temporary
        .persist(output)
        .map_err(|error| error.error)
        .with_context(|| format!("persisting {}", output.display()))?;
    aos_fs::sync_directory(parent)
        .with_context(|| format!("syncing output directory {}", parent.display()))?;
    Ok(())
}

pub(super) fn atomic_symlink(source: &Path, output: &Path) -> Result<()> {
    let parent = output_parent(output);
    ensure!(parent.is_dir(), "output parent does not exist");
    let temporary_directory = tempfile::Builder::new()
        .prefix(".aos-container-link-")
        .tempdir_in(parent)
        .context("creating private output-link staging directory")?;
    let temporary = temporary_directory.path().join("link");
    #[cfg(unix)]
    std::os::unix::fs::symlink(source, &temporary).context("creating temporary output symlink")?;
    #[cfg(not(unix))]
    return Err(anyhow::anyhow!(
        "OCI layout output links require a Unix host"
    ));
    fs::rename(&temporary, output)
        .with_context(|| format!("installing output link {}", output.display()))?;
    Ok(())
}

