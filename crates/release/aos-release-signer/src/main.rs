//! File-backed signing adapter for canonical AOS releases.
//!
//! `aos maintain release` commands never touch private keys; they invoke a
//! deployment-configured executable with the `sign-exchange-v1` operation and
//! verify whatever comes back against independently pinned public material.
//! This binary is such an executable for deployments whose keys live in
//! operator-owned files rather than an HSM or remote signing service, such as
//! the `andyl/experimental` registry.
//!
//! Modules:
//!
//! - [`config`] describes the JSON configuration that maps key ids to files.
//! - [`keys`] loads private keys and derives their public identities.
//! - [`sign`] authorizes a request and selects the signature mechanism.
//! - [`image`] performs Authenticode, kernel-module, and PCR-policy transforms.
//! - [`envelope`] signs operator approvals as release-evidence envelopes.
//!
//! Binary request/response framing lives in
//! [`aos_release_format::signing::exchange`]. The configuration path comes from
//! `--config` or the `AOS_RELEASE_SIGNER_CONFIG` environment variable. A
//! successful `sign-exchange-v1` writes nothing to standard error, because the
//! coordinator treats any diagnostic as a failed operation.

#![forbid(unsafe_code)]

mod config;
mod envelope;
mod image;
mod keys;
mod sign;

use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context as _, Result, bail};
use aos_release_format::canonical;
use aos_release_format::signing::exchange;
use clap::{Parser, Subcommand};
use rustix::fs::{Mode, OFlags, RenameFlags, openat, renameat_with};

use crate::config::SignerConfigV1;
use crate::keys::LoadedKey;

/// Upper bound for canonical JSON evidence payloads accepted by `sign-evidence`.
const MAX_EVIDENCE_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;

/// Opens `path` without following symlinks, verifies it is a regular file, and
/// reads at most `max_bytes` bytes into memory.
pub(crate) fn read_regular_file(path: &Path, max_bytes: usize, label: &str) -> Result<Vec<u8>> {
    let descriptor = openat(
        rustix::fs::CWD,
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .with_context(|| format!("opening {label} {}", path.display()))?;
    let file = File::from(descriptor);
    let metadata = file
        .metadata()
        .with_context(|| format!("inspecting {label} {}", path.display()))?;
    if !metadata.is_file() {
        bail!("{label} {} is not a regular file", path.display());
    }
    if metadata.len() > max_bytes as u64 {
        bail!("{label} {} exceeds {max_bytes}-byte limit", path.display());
    }
    let limit = (max_bytes as u64).saturating_add(1);
    let mut bytes = Vec::new();
    file.take(limit)
        .read_to_end(&mut bytes)
        .with_context(|| format!("reading {label} {}", path.display()))?;
    if bytes.len() > max_bytes {
        bail!("{label} {} exceeds {max_bytes}-byte limit", path.display());
    }
    Ok(bytes)
}

#[derive(Parser)]
#[command(name = "aos-release-signer", version, about = None, long_about = None)]
struct Cli {
    /// Configuration file; defaults to $AOS_RELEASE_SIGNER_CONFIG
    #[arg(long, global = true, value_name = "PATH")]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Serve one framed signing request from standard input (coordinator protocol)
    #[command(name = "sign-exchange-v1")]
    SignExchangeV1,
    /// Serve one framed batch of detached Ed25519 signing requests from standard input
    #[command(name = "sign-ed25519-batch")]
    SignEd25519Batch,
    /// Sign a canonical approval payload into a release-evidence envelope
    SignEvidence {
        /// Configured Ed25519 key id that approves the payload
        #[arg(long)]
        key_id: String,
        /// Canonical JSON payload to sign
        #[arg(long)]
        payload: PathBuf,
        /// New envelope path; existing files are never replaced
        #[arg(long)]
        output: PathBuf,
    },
    /// Load the configuration and print each key's public identity
    Show,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("aos-release-signer: {error:#}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<()> {
    let config = SignerConfigV1::load(cli.config.as_deref())?;
    match cli.command {
        Command::SignExchangeV1 => sign_exchange(&config),
        Command::SignEd25519Batch => sign_ed25519_batch(&config),
        Command::SignEvidence {
            key_id,
            payload,
            output,
        } => sign_evidence(&config, &key_id, &payload, &output),
        Command::Show => show(&config),
    }
}

/// Reads one request, signs it, and writes the framed response.
///
/// The response is fully computed before the first byte reaches standard
/// output, so a refused request leaves the stream empty.
fn sign_exchange(config: &SignerConfigV1) -> Result<()> {
    let mut stdin = io::stdin().lock();
    let request = exchange::read_request(&mut stdin)?;
    let signed = sign::sign_exchange(config, &request)?;
    let response = canonical::to_vec(&signed.response)?;

    let mut stdout = io::stdout().lock();
    exchange::write_response(&mut stdout, &response, &signed.output)
}

/// Reads one framed batch, signs every detached Ed25519 item, and writes all responses.
///
/// Every response is computed before anything reaches standard output, so any
/// authorization or validation error leaves the output stream empty.
fn sign_ed25519_batch(config: &SignerConfigV1) -> Result<()> {
    let mut stdin = io::stdin().lock();
    let requests = exchange::read_batch_request(&mut stdin)?;
    let responses = sign::sign_ed25519_batch(config, &requests)?
        .into_iter()
        .map(|response| canonical::to_vec(&response))
        .collect::<Result<Vec<_>>>()?;

    let mut stdout = io::stdout().lock();
    exchange::write_batch_response(&mut stdout, &responses)
}

fn write_evidence_envelope(output: &Path, envelope: &[u8]) -> Result<()> {
    let parent = match output.parent() {
        Some(path) if !path.as_os_str().is_empty() => path,
        _ => Path::new("."),
    };
    let mut staged = tempfile::Builder::new()
        .prefix(".aos-evidence-")
        .tempfile_in(parent)
        .with_context(|| format!("staging envelope in {}", parent.display()))?;
    staged
        .as_file_mut()
        .write_all(envelope)
        .with_context(|| format!("writing envelope {}", output.display()))?;
    staged
        .as_file()
        .sync_all()
        .with_context(|| format!("syncing envelope {}", output.display()))?;

    let temp_path = staged.into_temp_path();
    renameat_with(
        rustix::fs::CWD,
        &*temp_path,
        rustix::fs::CWD,
        output,
        RenameFlags::NOREPLACE,
    )
    .with_context(|| format!("publishing envelope {}", output.display()))?;
    // Disable TempPath's drop-time unlink now that the staged file has been moved.
    let _ = temp_path.keep();

    let parent_fd = openat(
        rustix::fs::CWD,
        parent,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening parent directory {}", parent.display()))?;
    File::from(parent_fd)
        .sync_all()
        .with_context(|| format!("syncing parent directory {}", parent.display()))?;
    Ok(())
}

fn sign_evidence(
    config: &SignerConfigV1,
    key_id: &str,
    payload: &Path,
    output: &Path,
) -> Result<()> {
    let bytes = read_regular_file(payload, MAX_EVIDENCE_PAYLOAD_BYTES, "evidence payload")?;
    let envelope = envelope::sign_evidence(config, key_id, &bytes)?;

    write_evidence_envelope(output, &envelope)?;
    println!("Wrote signed evidence envelope {}", output.display());
    Ok(())
}

fn show(config: &SignerConfigV1) -> Result<()> {
    println!("provider_revision: {}", config.provider_revision);
    println!("registries: {}", config.registries.join(", "));
    for entry in &config.keys {
        let key = LoadedKey::load(&entry.material)
            .with_context(|| format!("loading key {}", entry.key_id))?;
        let roles: Vec<String> = entry.roles.iter().map(|role| format!("{role:?}")).collect();
        println!(
            "{}: roles=[{}] identity={} material-digest={} public={}",
            entry.key_id,
            roles.join(", "),
            entry.verification_identity,
            key.verification_material_digest()?,
            key.public_summary()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::symlink;

    use super::*;

    #[test]
    fn read_evidence_payload_accepts_regular_and_rejects_oversized_or_symlink() -> Result<()> {
        let dir = tempfile::tempdir()?;

        let valid = dir.path().join("payload.json");
        fs::write(&valid, br#"{"ok":true}"#)?;
        assert_eq!(
            read_regular_file(&valid, MAX_EVIDENCE_PAYLOAD_BYTES, "evidence payload")?,
            br#"{"ok":true}"#
        );

        let link = dir.path().join("payload-link.json");
        symlink(&valid, &link)?;
        assert!(read_regular_file(&link, MAX_EVIDENCE_PAYLOAD_BYTES, "evidence payload").is_err());

        let oversized = dir.path().join("oversized.json");
        let file = File::create(&oversized)?;
        file.set_len(MAX_EVIDENCE_PAYLOAD_BYTES as u64 + 1)?;
        let err = read_regular_file(&oversized, MAX_EVIDENCE_PAYLOAD_BYTES, "evidence payload")
            .err()
            .context("expected oversized payload to be rejected")?;
        assert!(
            err.to_string().contains("exceeds"),
            "unexpected oversized payload error: {err:#}"
        );
        Ok(())
    }

    #[test]
    fn write_evidence_envelope_publishes_atomically_without_overwriting() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let output = dir.path().join("envelope.json");

        write_evidence_envelope(&output, br#"{"v":1}"#)?;
        assert_eq!(fs::read(&output)?, br#"{"v":1}"#);

        let err = write_evidence_envelope(&output, br#"{"v":2}"#)
            .err()
            .context("expected existing envelope not to be overwritten")?;
        assert!(err.to_string().contains("publishing envelope"));
        assert_eq!(fs::read(&output)?, br#"{"v":1}"#);

        // No leftover staged tempfiles in the parent directory.
        let entries: Vec<_> = fs::read_dir(dir.path())?.collect::<std::io::Result<_>>()?;
        assert_eq!(entries.len(), 1);
        Ok(())
    }
}
