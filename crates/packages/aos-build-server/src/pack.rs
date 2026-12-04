//! The AOS pack wire format ("AOSP") and pack import.
//!
//! A *pack* batches multiple NAR-serialized store paths into one upload so
//! a client can push a whole closure in a single
//! `POST /{view}/upload-pack` request instead of one PUT per path.
//!
//! # Wire format (version 1, all integers big-endian)
//!
//! ```text
//! header:   "AOSP" magic (4) | version u32 (4) | entry count u32 (4)
//! entry *N: store hash, 32 hex ASCII bytes | NAR size u64 (8) | NAR data
//! trailer:  SHA-256 digest of everything before it (32)
//! ```
//!
//! [`create_pack`] and [`parse_pack`] round-trip this format;
//! [`import_pack`] feeds each entry to `nix-store --import` and then
//! security-screens the resulting paths with [`validate_imported_path`],
//! which only admits `.drv` files and content-addressed (fixed-output)
//! paths — anything else could smuggle arbitrary binaries into the store
//! under an input-addressed name.

use std::process::Stdio;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

pub use aos_nar::pack::PackEntry;
use aos_nix::aos_nix_env;

/// Parses a pack from its wire format into its entries using [`aos_nar::pack::parse_pack`].
///
/// # Errors
///
/// Returns a descriptive message if the pack fails integrity, framing, policy,
/// or memory-reservation checks.
pub fn parse_pack(data: &[u8], maximum_entries: usize) -> Result<Vec<PackEntry>, String> {
    aos_nar::pack::parse_pack(data, maximum_entries).map_err(|error| error.to_string())
}

/// Serializes entries into the pack wire format using [`aos_nar::pack::create_pack`].
///
/// # Errors
///
/// Returns a descriptive message if any store hash is not 32 ASCII bytes or the
/// entry count overflows `u32`.
pub fn create_pack(entries: &[PackEntry]) -> Result<Vec<u8>, String> {
    aos_nar::pack::create_pack(entries).map_err(|error| error.to_string())
}

/// Validates that an imported store path is safe to accept.
///
/// Only two classes of path are admitted:
///
/// - `.drv` files — build recipes, not binaries, so always safe; and
/// - content-addressed (fixed-output) paths, detected by the presence of a
///   `ca` field in `nix path-info --json` output — their store hash is
///   derived from their contents, so a client cannot substitute malicious
///   bytes under a trusted name.
///
/// Everything else (regular input-addressed build outputs) is rejected;
/// such paths must be produced by the server's own builds instead of being
/// uploaded directly.
///
/// Note this consults the Nix store, so the path must already be imported
/// when called (it is used post-import to vet `nix-store --import` results).
///
/// # Errors
///
/// Returns a reason string if the path is neither a `.drv` nor
/// content-addressed, or if `nix path-info` cannot be run or its output
/// cannot be parsed.
pub async fn validate_imported_path(store_path: &str) -> Result<(), String> {
    // .drv files are always safe (they're build recipes, not binaries)
    if store_path.ends_with(".drv") {
        return Ok(());
    }

    // Check if the path is content-addressed by querying nix path-info.
    // Content-addressed paths have a "ca" field in their narinfo.
    //
    // `nix path-info` is part of the "new" CLI and only runs when the
    // `nix-command` experimental feature is enabled — without it the
    // process exits non-zero with `error: experimental Nix feature
    // 'nix-command' is disabled` on stderr. The aos rootfs ships no
    // system-wide `nix.conf`, so we have to opt in per-invocation.
    let output = tokio::process::Command::new("nix")
        .envs(aos_nix_env())
        .args([
            "--extra-experimental-features",
            "nix-command",
            "path-info",
            "--json",
            store_path,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .output()
        .await
        .map_err(|e| format!("failed to query path info: {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "nix path-info failed for {store_path}: {}",
            stderr.trim()
        ));
    }

    let json_str = String::from_utf8_lossy(&output.stdout);
    // nix path-info --json returns an array of objects or {path: {info}} format
    let parsed: serde_json::Value =
        serde_json::from_str(&json_str).map_err(|e| format!("failed to parse path info: {e}"))?;

    // Check for "ca" field which indicates content-addressed / fixed-output
    let has_ca = if let Some(arr) = parsed.as_array() {
        arr.first().and_then(|obj| obj.get("ca")).is_some()
    } else if let Some(obj) = parsed.as_object() {
        // Some versions return {path: {info}} format
        obj.values().next().and_then(|v| v.get("ca")).is_some()
    } else {
        false
    };

    if has_ca {
        Ok(())
    } else {
        tracing::warn!(path = %store_path, "imported path rejected: not .drv or content-addressed");
        Err(format!(
            "rejected: {store_path} is neither a .drv nor a content-addressed path"
        ))
    }
}

/// Imports pack entries into the Nix store via `nix-store --import`.
///
/// Entries are imported sequentially; every resulting store path is vetted
/// with [`validate_imported_path`] before being included in the returned
/// list. The import stops at the first failure, so earlier entries may
/// already be in the store when an error is returned.
///
/// # Errors
///
/// Returns a reason string if spawning or waiting on `nix-store --import`
/// fails, the import exits non-zero, or an imported path fails validation.
pub async fn import_pack(entries: &[PackEntry]) -> Result<Vec<String>, String> {
    tracing::info!(count = entries.len(), "importing pack entries");
    let mut paths = Vec::with_capacity(entries.len());

    for (i, entry) in entries.iter().enumerate() {
        let mut child = Command::new("nix-store")
            .envs(aos_nix_env())
            .arg("--import")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| format!("entry {i}: failed to spawn nix-store --import: {e}"))?;

        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| format!("entry {i}: no stdin on child process"))?;

        let nar_data = entry.nar_data.clone();
        let write_stdin = async move {
            stdin.write_all(&nar_data).await?;
            stdin.shutdown().await?;
            Ok::<(), std::io::Error>(())
        };

        let wait_for_output = child.wait_with_output();
        let (stdin_result, output_result) = tokio::join!(write_stdin, wait_for_output);
        let output =
            output_result.map_err(|e| format!("entry {i}: waiting for nix-store --import: {e}"))?;

        match stdin_result {
            Err(e) => {
                tracing::warn!(entry = i, hash = %entry.hash, error = %e, "stdin write error during pack import");
            }
            Ok(()) => {}
        }

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            tracing::error!(entry = i, hash = %entry.hash, stderr = %stderr, "pack entry import failed");
            return Err(format!(
                "entry {i} ({}): nix-store --import failed: {stderr}",
                entry.hash
            ));
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        for line in stdout.lines() {
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                // Validate the imported path
                if let Err(reason) = validate_imported_path(trimmed).await {
                    return Err(format!("entry {i} ({}): {reason}", entry.hash));
                }
                paths.push(trimmed.to_string());
            }
        }
    }

    Ok(paths)
}
