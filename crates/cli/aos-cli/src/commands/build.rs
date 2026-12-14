//! `aos build` — build a package from source.
//!
//! Local mode builds the `pkgs.<name>` attribute (or every package with
//! `--all`) via `nix-build` and prints the resulting store path. Remote
//! mode (`--remote URL`) evaluates the derivation locally, uploads any
//! store paths the server is missing (small `.drv` files batched into a
//! pack, large sources individually), then streams the remote build's
//! log and status events back to the terminal.

use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use tokio::io::{AsyncRead, AsyncReadExt as _};

use crate::error::CliError;
use aos_build_client::AosClient;
use aos_cli_ui::output::{OutputMode, Printer};
use aos_nix::NixRunner;
use aos_registry_format::consumer::validate_platform_name;

/// `aos build <package>` or `aos build --all`.
///
/// Builds the named package (the `pkgs.<package>` attribute) and prints
/// its store path, or builds every package when `all` is set.
///
/// # Errors
///
/// Returns an error if no package is named and `all` is not set, or if
/// the underlying `nix-build` fails.
pub fn run(
    nix: &NixRunner,
    printer: &Printer,
    package: Option<&str>,
    all: bool,
    target: Option<&str>,
) -> Result<()> {
    if let Some(target) = target {
        validate_platform_name(target)?;
    }

    if all {
        return build_all(nix, printer, target);
    }

    let package = package.ok_or_else(|| CliError::InvalidArgument {
        message: "provide a package name, or use --all to build everything".to_string(),
    })?;

    let attr = format!("pkgs.{package}");

    let target_label = target.map_or_else(String::new, |target| format!(" for {target}"));
    printer.info(&format!("Building package '{package}'{target_label}..."));

    let spinner = printer.activity(&format!("building {package}"));
    let store_path = match target {
        Some(target) => nix.build_for_target(&attr, None, target),
        None => nix.build(&attr, None),
    }
    .with_context(|| format!("building package '{package}'{target_label}"))?;
    spinner.finish_and_clear();

    if printer.json_if_active(&serde_json::json!({
        "package": package,
        "target": target,
        "store_path": store_path.to_string_lossy(),
    })) {
        return Ok(());
    }

    printer.success(&format!("Built {package} -> {}", store_path.display()));

    Ok(())
}

/// `aos build <package> --remote URL` — evaluate locally, upload, build remotely.
///
/// The pipeline: instantiate the derivation locally, authenticate with
/// the server, diff the derivation closure against the server's store,
/// upload missing paths, then request the build and stream its events
/// until a `complete` or `error` event arrives.
///
/// # Errors
///
/// Returns an error if `package` or `token` is missing, if any pipeline step
/// (local evaluation, authentication, closure export and upload, or the build
/// RPC stream) fails, or if the remote build terminates with a server `"error"`
/// event.
pub async fn run_remote(
    nix: &NixRunner,
    printer: &Printer,
    package: Option<&str>,
    target: Option<&str>,
    remote_url: &str,
    view: &str,
    token: Option<&str>,
) -> Result<()> {
    if let Some(target) = target {
        validate_platform_name(target)?;
    }

    let package = package.ok_or_else(|| CliError::InvalidArgument {
        message: "provide a package name for remote builds".to_string(),
    })?;
    let attr = format!("pkgs.{package}");
    let result = run_remote_attr(
        nix,
        printer,
        &RemoteBuildRequest {
            attr: &attr,
            label: package,
            target,
            remote_url,
            view,
            token,
        },
    )
    .await?;

    if printer.json_if_active(&serde_json::json!({
        "package": package,
        "target": target,
        "remote": remote_url,
        "view": view,
        "derivation": result.derivation,
        "success": result.success,
        "message": result.message,
    })) {
        if !result.success {
            return Err(CliError::AlreadyReported { exit_code: 1 }.into());
        }
        return Ok(());
    }

    if !result.success {
        let detail = result
            .message
            .as_deref()
            .filter(|msg| !msg.is_empty())
            .unwrap_or("remote build failed");
        bail!("remote build failed for '{package}': {detail}");
    }

    Ok(())
}

/// Inputs for remotely building one exact closed Nix attribute.
pub struct RemoteBuildRequest<'a> {
    /// Closed Nix attribute path to instantiate locally.
    pub attr: &'a str,
    /// Human-readable label shown in progress and error messages.
    pub label: &'a str,
    /// Optional target platform name for cross instantiation.
    pub target: Option<&'a str>,
    /// Remote build server URL.
    pub remote_url: &'a str,
    /// Target build view name on the remote server.
    pub view: &'a str,
    /// Explicit remote authentication token, if provided on the CLI.
    pub token: Option<&'a str>,
}

/// Stable completion identity returned by an exact remote build.
pub struct RemoteBuildResult {
    /// Locally instantiated derivation sent to the remote builder.
    pub derivation: String,
    /// Final remote completion or error message, when the stream supplied one.
    pub message: Option<String>,
    /// Whether the remote stream reported successful completion.
    pub success: bool,
}

/// Remotely builds one exact closed Nix attribute.
///
/// This is shared by package and container porcelain. Callers construct the
/// attribute from validated components; the remote protocol receives the
/// resulting derivation path and never evaluates a user-supplied expression.
///
/// # Errors
///
/// Returns an error when the token is missing or any local instantiation,
/// closure export, authentication, upload, or remote build-stream operation
/// fails.
pub async fn run_remote_attr(
    nix: &NixRunner,
    printer: &Printer,
    request: &RemoteBuildRequest<'_>,
) -> Result<RemoteBuildResult> {
    let RemoteBuildRequest {
        attr,
        label,
        target,
        remote_url,
        view,
        token,
    } = *request;
    let resolved_token = crate::commands::auth::resolve_build_token(token);
    let token = resolved_token
        .as_deref()
        .ok_or_else(|| CliError::InvalidArgument {
            message: "provide --token or set AOS_BUILD_TOKEN (or AOS_TOKEN) for remote builds"
                .to_string(),
        })?;

    let target_label = target.map_or_else(String::new, |target| format!(", target: {target}"));
    printer.info(&format!(
        "Remote build: {label} on {remote_url} (view: {view}{target_label})"
    ));

    // Evaluate locally to get the .drv path.
    let spinner = printer.activity(&format!("evaluating {label}"));
    let drv_path = match target {
        Some(target) => nix.instantiate_for_target(attr, target),
        None => nix.instantiate(attr),
    }
    .with_context(|| format!("evaluating '{label}'{target_label}"))?;
    spinner.finish_and_clear();
    let drv_str = drv_path.to_string_lossy().to_string();
    printer.info(&format!("Derivation: {drv_str}"));

    // Authenticate with the remote server.
    let spinner = printer.activity("authenticating");
    let client = AosClient::connect(remote_url, view, token)
        .await
        .context("authenticating with remote server")?;
    spinner.finish_and_clear();

    // Query runtime closure and find missing paths.
    let spinner = printer.activity("querying closure");
    let closure_output = nix.store_query(&drv_path, &["-qR"])?;
    let closure: Vec<String> = closure_output
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| l.trim().to_string())
        .collect();
    spinner.finish_and_clear();
    printer.info(&format!("Closure: {} paths", closure.len()));

    let spinner = printer.activity("querying missing paths");
    let missing = client.query_missing(&closure).await?;
    spinner.finish_and_clear();

    upload_missing_store_paths(&client, printer, &missing).await?;

    // Request remote build and stream events via ConnectRPC.
    printer.info("Starting remote build...");
    let (message, success) = stream_remote_build(&client, printer, &drv_str).await?;

    Ok(RemoteBuildResult {
        derivation: drv_str,
        message,
        success,
    })
}

/// Exports and uploads store paths missing from the remote builder.
///
/// Small `.drv` files are batched into an AOSP pack; large sources are uploaded
/// individually.
async fn upload_missing_store_paths(
    client: &AosClient,
    printer: &Printer,
    missing: &[String],
) -> Result<()> {
    if missing.is_empty() {
        printer.info("All paths present on server");
        return Ok(());
    }

    printer.info(&format!("Missing: {} paths to upload", missing.len()));

    const PACK_SIZE_LIMIT: usize = 1024 * 1024; // 1MB threshold

    let mut pack_paths = Vec::new();
    let mut large_paths = Vec::new();

    for path in missing {
        let exported = export_store_path_bounded(path).await?;
        let hash = path
            .rsplit('/')
            .next()
            .and_then(|b| b.split('-').next())
            .unwrap_or("unknown")
            .to_string();

        if path.ends_with(".drv") && exported.len() < PACK_SIZE_LIMIT {
            pack_paths.push(aos_nar::pack::PackPath {
                hash,
                nar_data: exported,
            });
        } else {
            large_paths.push((hash, exported));
        }
    }

    let pack_data = if pack_paths.is_empty() {
        None
    } else {
        Some(aos_nar::pack::create_pack(&pack_paths)?)
    };
    let upload_bytes = pack_data
        .as_ref()
        .map_or(0, |pack| pack.len() as u64)
        .checked_add(large_paths.iter().map(|(_, data)| data.len() as u64).sum())
        .context("remote build upload byte total overflow")?;
    let progress = printer.transfer("Uploading remote build inputs", upload_bytes);

    if let Some(pack_data) = pack_data.as_ref() {
        client
            .upload_pack(pack_data)
            .await
            .context("uploading path pack")?;
        progress.inc(pack_data.len() as u64);
    }

    for (hash, data) in &large_paths {
        client
            .upload(hash, data)
            .await
            .with_context(|| format!("uploading {hash}"))?;
        progress.inc(data.len() as u64);
    }
    progress.finish();
    Ok(())
}

/// Streams build log and status events for `drv_str` until completion or error.
async fn stream_remote_build(
    client: &AosClient,
    printer: &Printer,
    drv_str: &str,
) -> Result<(Option<String>, bool)> {
    let mut message = None;
    let mut success = false;
    client
        .build(drv_str, |event| {
            match event.event_type.as_str() {
                "log" => printer.plain(&event.message),
                "status" => printer.info(&format!("[status] {}", event.message)),
                "complete" => {
                    printer.success(&format!("Build complete: {}", event.message));
                    message = Some(event.message.clone());
                    success = true;
                    return false;
                }
                "error" => {
                    if printer.mode() != OutputMode::Json {
                        printer.error(&format!("Build error: {}", event.message));
                    }
                    message = Some(event.message.clone());
                    return false;
                }
                "daemon-unavailable" => {
                    printer.warning(&format!("[daemon] {}", event.message));
                }
                "drain" => {
                    printer.warning("Server is draining; will reconnect if disconnected");
                }
                _ => {}
            }
            true
        })
        .await?;
    Ok((message, success))
}

/// Build every package in the `pkgs` set and list the store paths.
fn build_all(nix: &NixRunner, printer: &Printer, target: Option<&str>) -> Result<()> {
    let target_label = target.map_or_else(String::new, |target| format!(" for {target}"));
    printer.info(&format!("Building all packages{target_label}..."));

    let spinner = printer.activity("building all packages");
    let paths = match target {
        Some(target) => nix.build_target_packages(target),
        None => nix.build_all("pkgs"),
    }
    .with_context(|| format!("building all packages{target_label}"))?;
    spinner.finish_and_clear();

    if printer.json_if_active(&serde_json::json!({
        "packages": paths.iter().map(|p| p.to_string_lossy().to_string()).collect::<Vec<_>>(),
        "target": target,
        "count": paths.len(),
    })) {
        return Ok(());
    }

    for path in &paths {
        printer.plain(&format!("  {}", path.display()));
    }

    printer.success(&format!("Built {} packages", paths.len()));

    Ok(())
}

/// Maximum bytes captured from a single `nix-store --export` stream (512 MiB).
const MAX_EXPORT_BYTES: usize = 512 * 1024 * 1024;

/// Maximum stderr diagnostic bytes retained from a failing `nix-store --export`.
const MAX_EXPORT_STDERR_BYTES: usize = 64 * 1024;

/// Hard wall-clock deadline for exporting a single store path.
const EXPORT_TIMEOUT: Duration = Duration::from_secs(300);

/// Exports one Nix store path asynchronously with bounded stdout/stderr
/// capture and a hard timeout so an unexpectedly huge or hung export cannot
/// exhaust memory or stall the build upload pipeline.
async fn export_store_path_bounded(path: &str) -> Result<Vec<u8>> {
    let mut child = tokio::process::Command::new("nix-store")
        .envs(aos_nix::env::aos_nix_env())
        .args(["--export", path])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("spawning nix-store --export for {path}"))?;

    let stdout = child
        .stdout
        .take()
        .context("nix-store --export child missing stdout pipe")?;
    let stderr = child
        .stderr
        .take()
        .context("nix-store --export child missing stderr pipe")?;

    let run = async {
        let (stdout_bytes, stderr_bytes) = tokio::try_join!(
            read_bounded_strict(stdout, MAX_EXPORT_BYTES),
            read_bounded_draining(stderr, MAX_EXPORT_STDERR_BYTES),
        )
        .with_context(|| format!("exporting {path}"))?;

        let status = child
            .wait()
            .await
            .with_context(|| format!("waiting for nix-store --export for {path}"))?;
        Ok::<_, anyhow::Error>((status, stdout_bytes, stderr_bytes))
    };

    let (status, stdout_bytes, stderr_bytes) = match tokio::time::timeout(EXPORT_TIMEOUT, run).await
    {
        Ok(Ok(result)) => result,
        Ok(Err(err)) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            return Err(err);
        }
        Err(_) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            bail!(
                "nix-store --export timed out after {}s for {path}",
                EXPORT_TIMEOUT.as_secs()
            );
        }
    };

    if !status.success() {
        let stderr_text = String::from_utf8_lossy(&stderr_bytes);
        let detail = stderr_text.trim();
        if detail.is_empty() {
            bail!("nix-store --export failed for {path} ({status})");
        }
        bail!("nix-store --export failed for {path} ({status}): {detail}");
    }

    Ok(stdout_bytes)
}

/// Reads an async stream into memory, failing closed if it exceeds `limit` bytes.
async fn read_bounded_strict<R: AsyncRead + Unpin>(mut reader: R, limit: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut chunk = [0_u8; 8192];
    loop {
        let count = reader.read(&mut chunk).await?;
        if count == 0 {
            return Ok(out);
        }
        let next_len = out
            .len()
            .checked_add(count)
            .context("subprocess output size overflow")?;
        if next_len > limit {
            bail!("subprocess output exceeded {limit}-byte limit");
        }
        out.extend_from_slice(&chunk[..count]);
    }
}

/// Reads up to `limit` bytes from an async stream and drains any remainder so
/// the writer never stalls on a full OS pipe.
async fn read_bounded_draining<R: AsyncRead + Unpin>(
    mut reader: R,
    limit: usize,
) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut chunk = [0_u8; 4096];
    loop {
        let count = reader.read(&mut chunk).await?;
        if count == 0 {
            return Ok(out);
        }
        let remaining = limit.saturating_sub(out.len());
        if remaining > 0 {
            out.extend_from_slice(&chunk[..count.min(remaining)]);
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn read_bounded_strict_accepts_exact_limit_and_rejects_overflow() {
        let exact = read_bounded_strict(&b"abcd"[..], 4).await.unwrap();
        assert_eq!(exact, b"abcd");

        let err = read_bounded_strict(&b"abcde"[..], 4).await.unwrap_err();
        assert!(err.to_string().contains("4-byte limit"), "{err}");
    }

    #[tokio::test]
    async fn read_bounded_draining_caps_retained_bytes_and_drains_tail() {
        let retained = read_bounded_draining(&b"hello world"[..], 5).await.unwrap();
        assert_eq!(retained, b"hello");
    }
}
