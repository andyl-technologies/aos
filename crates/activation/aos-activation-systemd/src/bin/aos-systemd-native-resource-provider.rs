//! Executes bounded native ancillary resource invocations using systemd ownership records.

#![forbid(unsafe_code)]

use std::io::Write;

use anyhow::{Context, Result, bail};
use aos_activation::activation::Invocation;
use aos_activation::provider::read_bounded_document;
use aos_activation_systemd::resource_effects;

const MAX_DOCUMENT_BYTES: u64 = 256 * 1024;
const MAX_IDENTITY_AUTHORITY_BYTES: u64 = 64 * 1024 * 1024;

#[tokio::main]
async fn main() {
    if let Err(error) = run().await {
        eprintln!("native systemd resource: {error:#}");
        std::process::exit(1);
    }
}

fn resolve_shells<'a>(
    login_shell: Option<&'a str>,
    nologin_shell: Option<&'a str>,
) -> Result<Option<(&'a str, &'a str)>> {
    match (login_shell, nologin_shell) {
        (Some(login), Some(nologin)) => Ok(Some((login, nologin))),
        (None, None) => Ok(None),
        _ => bail!("both pinned shell executables are required"),
    }
}

async fn run() -> Result<()> {
    let mut arguments = std::env::args().skip(1);
    let mut credentials = None;
    let mut login_shell = None;
    let mut nologin_shell = None;
    let action = loop {
        let argument = arguments.next().context("missing action")?;
        let target = match argument.as_str() {
            "--systemd-creds" => &mut credentials,
            "--login-shell" => &mut login_shell,
            "--nologin-shell" => &mut nologin_shell,
            _ => break argument,
        };
        if target.is_some() {
            bail!("duplicate pinned executable option");
        }
        *target = Some(arguments.next().context("missing pinned executable")?);
    };
    if action == "render-resource-groups" {
        if arguments.next().as_deref() != Some("--output-dir") {
            bail!("resource group renderer requires --output-dir");
        }
        let output = arguments.next().context("missing output directory")?;
        if arguments.next().is_some() {
            bail!("unexpected resource group renderer option");
        }
        // The packaged wrapper supplies these pinned tools for dispatch. Seed
        // rendering does not execute them or require a running manager.
        let bytes = read_bounded_document(std::io::stdin().lock(), MAX_DOCUMENT_BYTES)
            .context("reading resource group seeds (256 KiB bound)")?;
        return resource_effects::render_resource_groups(&bytes, std::path::Path::new(&output));
    }
    if action == "restore-identities" {
        if arguments.next().is_some() {
            bail!("unexpected identity restoration option");
        }
        let bytes = read_bounded_document(std::io::stdin().lock(), MAX_IDENTITY_AUTHORITY_BYTES)
            .context("reading retained identity authority (64 MiB bound)")?;
        let shells = resolve_shells(login_shell.as_deref(), nologin_shell.as_deref())?;
        return resource_effects::restore_identities(&bytes, shells);
    }
    if arguments.next().is_some() || !matches!(action.as_str(), "apply" | "remove" | "observe") {
        bail!("expected apply, remove, or observe");
    }

    let bytes = read_bounded_document(std::io::stdin().lock(), MAX_DOCUMENT_BYTES)
        .context("reading native resource invocation (256 KiB bound)")?;
    let limits = aos_core::limits::JsonLimits {
        max_bytes: 262_144,
        max_depth: 64,
        max_items: 16_384,
        max_string_bytes: 65_536,
    };
    let invocation: Invocation = limits.decode(&bytes, "native resource invocation")?;
    let shells = resolve_shells(login_shell.as_deref(), nologin_shell.as_deref())?;
    let output =
        resource_effects::execute(&invocation, &action, credentials.as_deref(), shells).await?;
    serde_json::to_writer(std::io::stdout().lock(), &output)?;
    std::io::stdout().write_all(b"\n")?;
    Ok(())
}
