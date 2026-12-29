//! `aos maintain release revert --bad <release-id> --to-commit <sha>`:
//! fix-forward patch release preparation from a known-good commit.
//!
//! Canonical AOS releases are strictly monotonic — TUF anti-rollback and
//! registry channel floors forbid downgrading to a prior version. Reverting a
//! bad release therefore prepares a strictly higher canonical patch release
//! built from `<known-good-sha>`, reusing cached predecessor NARs, signed
//! `.narinfo`s, and predecessor evidence where unchanged.

use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context as _, Result, bail};
use aos_cli_ui::output::{OutputMode, Printer};
use aos_nix::NixRunner;
use aos_release_format::version::{ReleaseId, ReleaseVersion};
use serde::{Deserialize, Serialize};

use super::super::capture;
use super::super::config::MaintainerConfig;
use super::workdir::{self, WorkDir};
use super::{new, steps};
use crate::options::{ReleaseNewArgs, ReleaseRevertArgs};

/// Exact schema identifier of `<work>/revert.json`.
const REVERT_RECORD_SCHEMA: &str = "aos.release.revert/v1";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RevertRecord {
    pub(super) schema_version: String,
    pub(super) registry: String,
    pub(super) bad_release_id: String,
    pub(super) target_release_id: String,
    pub(super) target_version: String,
    pub(super) known_good_commit: String,
    pub(super) predecessor_bundle: Option<PathBuf>,
    pub(super) prepared_at: String,
}

/// Reads and validates `<work>/revert.json` for bootstrapping `run --work`.
///
/// # Errors
///
/// Returns an error when the file cannot be read, is not canonical JSON, or
/// carries an unexpected schema version.
pub(super) fn read_revert_record(path: &Path) -> Result<RevertRecord> {
    let bytes = capture::control_file(path, "revert record")?;
    let record: RevertRecord = aos_release_format::canonical::from_slice(&bytes, "revert record")?;
    if record.schema_version != REVERT_RECORD_SCHEMA {
        bail!(
            "unsupported revert record schema: {}",
            record.schema_version
        );
    }
    Ok(record)
}

/// Returns whether a `revert` invocation needs a Nix environment.
pub(super) const fn requires_nix(args: &ReleaseRevertArgs) -> bool {
    !args.prepare_only
}

/// Prepares (and, unless `--prepare-only`, freezes the plan for) a strictly
/// higher fix-forward patch release superseding `--bad` from `--to-commit`.
///
/// # Errors
///
/// Returns an error when `--bad` is not a valid canonical [`ReleaseId`],
/// `--version` is not strictly higher than `--bad`, `--to-commit` is not a
/// valid lowercase Git commit SHA (or does not match the checked-out commit
/// when planning with Nix), or writing the revert work directory fails.
pub(super) async fn run(
    args: &ReleaseRevertArgs,
    nix: Option<&NixRunner>,
    printer: &Printer,
) -> Result<()> {
    let bad_id = ReleaseId::parse(&args.bad).with_context(|| {
        format!(
            "--bad '{}' must be a valid canonical ReleaseId (release-<YYYY>.<M>.<P>[-rc.<N>|-dev.<YYYYMMDD>.<N>])",
            args.bad
        )
    })?;
    let target_version = resolve_fix_forward_version(&bad_id, args.version.as_deref())?;
    let target_id = target_version.release_id();
    let known_good_commit = validate_commit_sha(&args.to_commit)?;

    let (_, config) = MaintainerConfig::load(args.config.as_deref())?;
    let work = WorkDir::new(
        &args
            .work
            .clone()
            .unwrap_or_else(|| config.work_root.join(target_id.as_str())),
    )?;

    if let Some(nix_runner) = nix {
        verify_repo_at_commit(nix_runner.root(), &known_good_commit)?;
    }

    std::fs::create_dir_all(work.root())
        .with_context(|| format!("creating revert work directory {}", work.root().display()))?;

    let prepared_at = steps::now();
    let record = RevertRecord {
        schema_version: REVERT_RECORD_SCHEMA.to_owned(),
        registry: config.registry.clone(),
        bad_release_id: bad_id.to_string(),
        target_release_id: target_id.to_string(),
        target_version: target_version.to_string(),
        known_good_commit: known_good_commit.clone(),
        predecessor_bundle: config.predecessor_bundle.clone(),
        prepared_at,
    };
    workdir::write_new_json(&work.revert_record(), &record)?;

    if !args.prepare_only {
        let nix_runner = nix.context("revert without --prepare-only requires a Nix environment")?;
        let quiet_printer;
        let new_printer = if printer.mode() == OutputMode::Json {
            quiet_printer = Printer::new(0, true, false);
            &quiet_printer
        } else {
            printer
        };
        new::run(
            &ReleaseNewArgs {
                registry: config.registry.clone(),
                tier: None,
                hub: None,
                version: target_version.to_string(),
                release_id: Some(target_id.to_string()),
                images: args.images.clone(),
                packages_only: false,
                branch_prefix: args.branch_prefix.clone(),
                override_dir: args.override_dir.clone(),
                first_release: false,
                source_registry: None,
                request_only: false,
                work: Some(work.root().to_path_buf()),
                config: args.config.clone(),
            },
            nix_runner,
            new_printer,
        )
        .await?;
    }

    if printer.json_if_active(&serde_json::json!({
        "schema_version": "aos.release.porcelain-revert/v1",
        "registry": config.registry,
        "bad_release_id": bad_id.as_str(),
        "target_release_id": target_id.as_str(),
        "target_version": target_version.as_str(),
        "known_good_commit": known_good_commit,
        "predecessor_bundle": config.predecessor_bundle,
        "prepare_only": args.prepare_only,
        "work_dir": work.root(),
        "revert_record": work.revert_record(),
    })) {
        return Ok(());
    }

    if args.prepare_only {
        printer.success(&format!(
            "Prepared fix-forward revert {} (superseding {}) from commit {} in {}; \
             check out {} and run `aos maintain release run --version {} --work {}`",
            target_id,
            bad_id,
            known_good_commit,
            work.root().display(),
            known_good_commit,
            target_version,
            work.root().display(),
        ));
    } else {
        printer.success(&format!(
            "Planned fix-forward revert {} (superseding {}) from commit {} in {}; \
             continue with `aos maintain release run --work {}`",
            target_id,
            bad_id,
            known_good_commit,
            work.root().display(),
            work.root().display(),
        ));
    }
    Ok(())
}

/// Resolves and strictly validates the fix-forward canonical version above `bad`.
///
/// # Errors
///
/// Returns an error if `explicit` is not a valid canonical [`ReleaseVersion`]
/// or does not strictly supersede `bad.version()`.
pub(super) fn resolve_fix_forward_version(
    bad: &ReleaseId,
    explicit: Option<&str>,
) -> Result<ReleaseVersion> {
    let target = match explicit {
        Some(raw) => ReleaseVersion::parse(raw)
            .with_context(|| format!("invalid fix-forward --version '{raw}'"))?,
        None => next_fix_forward_version(bad.version())?,
    };
    if target <= *bad.version() {
        bail!(
            "fix-forward version '{}' must strictly supersede bad release '{}' \
             (monotonic anti-rollback forbids equal or lower versions)",
            target,
            bad
        );
    }
    Ok(target)
}

/// Computes the next monotonically higher canonical version within the same
/// release class (`stable` -> `patch + 1`, `-rc.N` -> `-rc.(N+1)`,
/// `-dev.YYYYMMDD.N` -> `-dev.YYYYMMDD.(N+1)`).
fn next_fix_forward_version(bad: &ReleaseVersion) -> Result<ReleaseVersion> {
    let raw = if bad.is_stable() {
        let next_patch = bad
            .patch()
            .checked_add(1)
            .context("release patch counter overflow")?;
        format!("{}.{}.{}", bad.year(), bad.month(), next_patch)
    } else if let Some(rc_num) = bad.semver().pre.as_str().strip_prefix("rc.") {
        let parsed: u64 = rc_num
            .parse()
            .with_context(|| format!("parsing rc counter in '{bad}'"))?;
        let next = parsed
            .checked_add(1)
            .context("release candidate counter overflow")?;
        format!("{}.{}.{}-rc.{next}", bad.year(), bad.month(), bad.patch())
    } else if let Some(dev_rest) = bad.semver().pre.as_str().strip_prefix("dev.") {
        let (date, seq) = dev_rest
            .split_once('.')
            .with_context(|| format!("parsing dev prerelease in '{bad}'"))?;
        let parsed: u64 = seq
            .parse()
            .with_context(|| format!("parsing dev sequence in '{bad}'"))?;
        let next = parsed
            .checked_add(1)
            .context("dev snapshot sequence overflow")?;
        format!(
            "{}.{}.{}-dev.{date}.{next}",
            bad.year(),
            bad.month(),
            bad.patch()
        )
    } else {
        bail!("unsupported canonical prerelease in '{bad}'");
    };

    let derived = ReleaseVersion::parse(&raw)?;
    if derived <= *bad {
        bail!("derived fix-forward version '{derived}' does not supersede '{bad}'");
    }
    Ok(derived)
}

/// Validates that `raw` is a canonical lowercase hexadecimal Git commit OID
/// (40-char SHA-1 or 64-char SHA-256).
fn validate_commit_sha(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    let valid_len = matches!(trimmed.len(), 40 | 64);
    let valid_hex = trimmed
        .bytes()
        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
    if !valid_len || !valid_hex {
        bail!(
            "--to-commit '{}' must be a full lowercase 40-char SHA-1 or 64-char SHA-256 commit OID",
            raw
        );
    }
    Ok(trimmed.to_owned())
}

/// Verifies that `commit` exists in `repo` and that `HEAD` is checked out at
/// that exact commit so the fix-forward plan binds the intended known-good tree.
fn verify_repo_at_commit(repo: &Path, commit: &str) -> Result<()> {
    let verify = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["rev-parse", "--verify", &format!("{commit}^{{commit}}")])
        .output()
        .with_context(|| format!("verifying commit {commit} in {}", repo.display()))?;
    if !verify.status.success() {
        bail!(
            "known-good commit {commit} does not exist in repository {}",
            repo.display()
        );
    }

    let head = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["rev-parse", "HEAD"])
        .output()
        .with_context(|| format!("reading HEAD commit in {}", repo.display()))?;
    if !head.status.success() {
        bail!("failed to read HEAD commit in {}", repo.display());
    }
    let current = String::from_utf8(head.stdout)
        .context("git rev-parse HEAD output is not UTF-8")?
        .trim()
        .to_owned();
    if current != commit {
        bail!(
            "repository HEAD is {current}, not --to-commit {commit}; \
             check out a fix-forward branch at {commit} (or pass --prepare-only) before planning"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workflow::testing::config_fixture;

    #[test]
    fn fix_forward_version_strictly_supersedes_bad_release_across_all_classes() -> Result<()> {
        let stable = ReleaseId::parse("release-2026.10.0")?;
        assert_eq!(
            resolve_fix_forward_version(&stable, None)?.as_str(),
            "2026.10.1"
        );

        let rc = ReleaseId::parse("release-2026.10.0-rc.2")?;
        assert_eq!(
            resolve_fix_forward_version(&rc, None)?.as_str(),
            "2026.10.0-rc.3"
        );

        let dev = ReleaseId::parse("release-2026.10.0-dev.20261001.1")?;
        assert_eq!(
            resolve_fix_forward_version(&dev, None)?.as_str(),
            "2026.10.0-dev.20261001.2"
        );

        // Explicit higher version succeeds; equal or lower fails closed.
        assert_eq!(
            resolve_fix_forward_version(&stable, Some("2026.10.5"))?.as_str(),
            "2026.10.5"
        );
        assert!(resolve_fix_forward_version(&stable, Some("2026.10.0")).is_err());
        assert!(resolve_fix_forward_version(&stable, Some("2026.9.9")).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn revert_prepare_only_validates_canonical_id_and_writes_revert_record() -> Result<()> {
        let fixture = config_fixture()?;
        let printer = Printer::new(0, true, false);
        let good_sha = "a".repeat(40);

        // Non-canonical `aos-*` or bare version fails closed.
        for bad in ["aos-2026.10.0", "2026.10.0", "release-v2026.10.0"] {
            assert!(
                run(
                    &ReleaseRevertArgs {
                        bad: bad.to_owned(),
                        to_commit: good_sha.clone(),
                        version: None,
                        images: None,
                        override_dir: None,
                        branch_prefix: None,
                        prepare_only: true,
                        work: None,
                        config: Some(fixture.path.clone()),
                    },
                    None,
                    &printer,
                )
                .await
                .is_err()
            );
        }

        // Invalid commit SHA fails closed.
        assert!(
            run(
                &ReleaseRevertArgs {
                    bad: "release-2026.10.0".to_owned(),
                    to_commit: "not-a-sha".to_owned(),
                    version: None,
                    images: None,
                    override_dir: None,
                    branch_prefix: None,
                    prepare_only: true,
                    work: None,
                    config: Some(fixture.path.clone()),
                },
                None,
                &printer,
            )
            .await
            .is_err()
        );

        // Valid prepare-only writes revert.json with strictly higher release id.
        run(
            &ReleaseRevertArgs {
                bad: "release-2026.10.0".to_owned(),
                to_commit: good_sha.clone(),
                version: None,
                images: None,
                override_dir: None,
                branch_prefix: None,
                prepare_only: true,
                work: None,
                config: Some(fixture.path.clone()),
            },
            None,
            &printer,
        )
        .await?;

        let revert_file = fixture
            .config
            .work_root
            .join("release-2026.10.1/revert.json");
        assert!(revert_file.is_file());
        let text = std::fs::read_to_string(&revert_file)?;
        assert!(text.contains("release-2026.10.0"));
        assert!(text.contains("release-2026.10.1"));
        assert!(text.contains(&good_sha));
        Ok(())
    }
}
