//! Registry publication pack generation and compression policy.

use crate::registry::thinpack;
use anyhow::{Context, Result, bail};
use aos_registry_client::registry::pack::{ZSTD_LEVEL, ZSTD_LONG};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use tokio::io::AsyncReadExt as _;
use tokio::process::Command;
/// Kind of a semver release for the guaranteed delta scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReleaseKind {
    /// `X.0.0`
    Major,
    /// `X.Y.0`, where `Y > 0`.
    Minor,
    /// `X.Y.Z`, where `Z > 0`.
    Patch,
}

/// Classify a release by its semver triple.
pub fn release_kind(version: &semver::Version) -> ReleaseKind {
    if version.minor == 0 && version.patch == 0 {
        ReleaseKind::Major
    } else if version.patch == 0 {
        ReleaseKind::Minor
    } else {
        ReleaseKind::Patch
    }
}

/// Return the guaranteed delta bases for `release`, newest to oldest.
///
/// The returned versions are selected only from `published`; missing bases are
/// skipped and duplicate bases are collapsed.
pub fn scheme_deltas(
    release: &semver::Version,
    published: &[semver::Version],
) -> Vec<semver::Version> {
    let mut bases = Vec::new();
    match release_kind(release) {
        ReleaseKind::Major => {
            if release.major > 0 {
                push_if_published(
                    &mut bases,
                    published,
                    semver::Version::new(release.major - 1, 0, 0),
                );
            }
        }
        ReleaseKind::Minor => {
            if release.minor > 0 {
                push_if_published(
                    &mut bases,
                    published,
                    semver::Version::new(release.major, release.minor - 1, 0),
                );
            }
            push_if_published(
                &mut bases,
                published,
                semver::Version::new(release.major, 0, 0),
            );
        }
        ReleaseKind::Patch => {
            for offset in 1..=3 {
                if release.patch >= offset {
                    push_if_published(
                        &mut bases,
                        published,
                        semver::Version::new(release.major, release.minor, release.patch - offset),
                    );
                }
            }
            push_if_published(
                &mut bases,
                published,
                semver::Version::new(release.major, release.minor, 0),
            );
        }
    }
    bases
}

pub use aos_registry_client::registry::pack::{full_pack, full_packs};

/// Generate a thin delta pack from `from_commit` to `to_commit`.
///
/// The output filename is `delta-<from_semver>.pack`. The pack references base
/// objects it does not contain; consumers complete it with
/// [`index_pack_fix_thin`].
///
/// # Errors
///
/// Returns an error if the output directory cannot be created or the pack
/// cannot be generated.
pub async fn thin_delta(
    repo: &Path,
    from_commit: &str,
    to_commit: &str,
    from_semver: &semver::Version,
    out_dir: &Path,
) -> Result<PathBuf> {
    tokio::fs::create_dir_all(out_dir)
        .await
        .with_context(|| format!("creating {}", out_dir.display()))?;
    let out = out_dir.join(format!("delta-{from_semver}.pack"));
    let repo = repo.to_path_buf();
    let from = from_commit.to_string();
    let to = to_commit.to_string();
    let out_path = out.clone();
    tokio::task::spawn_blocking(move || thinpack::write_thin_pack(&repo, &from, &to, &out_path))
        .await
        .context("thin-pack task panicked")??;
    Ok(out)
}

/// Compress `path` with zstd, producing `<path>.zst`.
///
/// Uses the module's fixed ultra level ([`ZSTD_LEVEL`]) and long-distance
/// window ([`ZSTD_LONG`]), optionally with a trained dictionary.
///
/// # Errors
///
/// Returns an error if the `zstd` command cannot be run or exits non-zero.
pub async fn zstd_compress(path: &Path, dict: Option<&Path>) -> Result<PathBuf> {
    let mut out = path.as_os_str().to_os_string();
    out.push(".zst");
    let out = PathBuf::from(out);

    let mut cmd = Command::new("zstd");
    cmd.arg("--ultra")
        .arg(ZSTD_LEVEL)
        .arg(format!("--long={ZSTD_LONG}"));
    if let Some(dict) = dict {
        cmd.arg("-D").arg(dict);
    }
    cmd.arg("-f").arg("-o").arg(&out).arg(path);

    run_status(cmd, "zstd compress").await?;
    Ok(out)
}

/// Append `candidate` to `bases` if it is published and not already present.
fn push_if_published(
    bases: &mut Vec<semver::Version>,
    published: &[semver::Version],
    candidate: semver::Version,
) {
    if published.contains(&candidate) && !bases.contains(&candidate) {
        bases.push(candidate);
    }
}

/// Upper bound for a single `zstd` pack compression subprocess.
const PACK_COMMAND_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(600);

/// Maximum stderr bytes retained from a pack compression subprocess for error diagnostics.
const MAX_PACK_STDERR_BYTES: u64 = 64 * 1024;

/// Run a command with bounded stderr capture and fail with its stderr if it exits non-zero.
async fn run_status(mut cmd: Command, label: &str) -> Result<()> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let mut child = cmd.spawn().with_context(|| format!("running {label}"))?;
    let mut stderr = child
        .stderr
        .take()
        .with_context(|| format!("capturing stderr for {label}"))?;

    let read_stderr = async {
        let mut buf = Vec::new();
        (&mut stderr)
            .take(MAX_PACK_STDERR_BYTES + 1)
            .read_to_end(&mut buf)
            .await
            .with_context(|| format!("reading stderr for {label}"))?;
        let truncated = buf.len() > MAX_PACK_STDERR_BYTES as usize;
        if truncated {
            buf.truncate(MAX_PACK_STDERR_BYTES as usize);
            // Drain any remaining stderr so the child cannot block on a full pipe before exiting.
            let _ = tokio::io::copy(&mut stderr, &mut tokio::io::sink()).await;
        }
        Ok::<_, anyhow::Error>((buf, truncated))
    };

    let wait_child = async {
        child
            .wait()
            .await
            .with_context(|| format!("waiting for {label}"))
    };

    let ((stderr_bytes, truncated), status) = tokio::time::timeout(PACK_COMMAND_TIMEOUT, async {
        tokio::try_join!(read_stderr, wait_child)
    })
    .await
    .with_context(|| {
        format!(
            "{label} timed out after {}s",
            PACK_COMMAND_TIMEOUT.as_secs()
        )
    })??;

    if !status.success() {
        let message = String::from_utf8_lossy(&stderr_bytes);
        let trimmed = message.trim();
        if truncated {
            bail!("{label} failed: {trimmed} (stderr truncated)");
        }
        bail!("{label} failed: {trimmed}");
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> semver::Version {
        semver::Version::parse(s).unwrap()
    }

    #[test]
    fn release_kind_classifies_triple() {
        assert_eq!(release_kind(&v("1.0.0")), ReleaseKind::Major);
        assert_eq!(release_kind(&v("1.1.0")), ReleaseKind::Minor);
        assert_eq!(release_kind(&v("1.1.1")), ReleaseKind::Patch);
    }

    #[test]
    fn scheme_deltas_first_major_is_empty() {
        assert!(scheme_deltas(&v("1.0.0"), &[]).is_empty());
    }

    #[test]
    fn scheme_deltas_next_major_uses_prior_major() {
        assert_eq!(scheme_deltas(&v("2.0.0"), &[v("1.0.0")]), vec![v("1.0.0")],);
    }

    #[test]
    fn scheme_deltas_minor_dedups_to_minor_base() {
        assert_eq!(scheme_deltas(&v("1.1.0"), &[v("1.0.0")]), vec![v("1.0.0")],);
    }

    #[test]
    fn scheme_deltas_minor_uses_last_minor_and_major() {
        assert_eq!(
            scheme_deltas(&v("1.2.0"), &[v("1.0.0"), v("1.1.0")]),
            vec![v("1.1.0"), v("1.0.0")],
        );
    }

    #[test]
    fn scheme_deltas_patch_collapses_to_minor_base() {
        assert_eq!(
            scheme_deltas(&v("1.1.2"), &[v("1.1.0"), v("1.1.1")]),
            vec![v("1.1.1"), v("1.1.0")],
        );
    }

    #[test]
    fn scheme_deltas_patch_full_fan() {
        assert_eq!(
            scheme_deltas(&v("1.1.3"), &[v("1.1.0"), v("1.1.1"), v("1.1.2")],),
            vec![v("1.1.2"), v("1.1.1"), v("1.1.0")],
        );
    }
}
