//! The per-release work directory driven by the porcelain.
//!
//! `aos maintain release new` creates `<work_root>/<release_id>/`; every later
//! porcelain command selects it with `--work DIR`, or else the sole active
//! release under the configuration's `work_root` (failing closed when more than
//! one active release exists). Read-only inspection (`status`, `explain`) falls
//! back to the newest completed release when no active release exists. Leaf
//! commands write their outputs into this tree without replacing an existing
//! path; the only file the driver rewrites is the `release.toml` index (and the
//! `journal.jsonl` convenience link beside it).
//!
//! ```text
//! release.toml                     index: registry, version, release_id,
//!                                  config digest, created_at, latest_journal
//! state.sqlite                     authoritative 6-stage SQLite state ledger
//! journal.jsonl                    single canonical exported release journal
//! request.json, plan.json          derived request and frozen plan
//! revert.json                      fix-forward revert provenance (when reverted)
//! overrides/emergency-*.json       audited emergency override records
//! channels/<slug>/halt-*.json      audited rollout halt records
//! plan.superseded-<n>.json         plans replaced by an accepted override
//! contract.json                    exported contract the request binds
//! contributor-authorization.json   public summary bound by the plan
//! inputs/source-registry/          operator: clean authoring registry at the base
//! inputs/container/                legacy fallback: externally signed OCI release bundle
//! inputs/advisory-disposition.json operator: reviewed advisory disposition
//! bootstrap/<role>/                operator: step bootstrap output of a first
//!                                  release (signed-intents/, bootstrap-evidence.json)
//! build/                           build report, SBOM, build journal
//! images/<platform>/<variant>/     finalize-image work, finalized/ output
//! containers/<image>/finalized/    sign-exchange-v1 signed OCI release bundle
//! registry/prepared/               isolated registry (finalized in place)
//! registry/transaction.json        transaction for operator review
//! registry/transaction-accepted.json
//! registry/result.json             finalize-registry result
//! cache/                           signed static cache
//! assembled/                       payload and unsigned manifest payload
//! finalized/signing/               multi-party manifest signing request & shares
//! finalized/{bundle,release-journal.jsonl}
//! verification.json                offline verification record
//! publish/<slug>/release-record.json
//!                                  step record (first production destination)
//! publish/<slug>/signing/          multi-party TUF & timestamp signing requests & shares
//! publish/<slug>/tuf/metadata/     step tuf at the surface's next versions
//! publish/<slug>/tuf/surface-state.json
//!                                  surface TUF state the versions came from
//! publish/<slug>/timestamp/        one timestamp attempt, retired as a unit:
//!                                  previous-timestamp.json (served), timestamp.json
//!                                  (step timestamp refresh), surface/ (step
//!                                  compose-surface), overlay/ (immutable subset
//!                                  step publish uploads), published/ (step
//!                                  timestamp publish)
//! publish/<slug>/timestamp.retired-<n>/
//! publish/<slug>/uploaded/         --stop-after-upload candidate (stage.json, staged-upload.json)
//! publish/<slug>/published/        receipt.json, release-journal.jsonl
//! qualification/<slug>/<phase>/    prepared/, review-<key>.json, signed/
//! qualification/<slug>/<phase>.retired-<n>/
//! channels/<slug>/ring-<n>/        channel-receipt.json, release-journal.jsonl
//! channels/<slug>/completion-<key>.json
//! channels/<slug>/complete/        completion evidence and journal
//! abort/                           abort-reason.json, release-journal.jsonl (terminal failed)
//! journal.jsonl                    link to the latest journal
//! ```
//!
//! `<slug>` is the destination name with `/` replaced by `-`, for example
//! `production-stable`; `<phase>` is `staging`, `rollout-<ring>`, or
//! `complete`.

mod discovery;
mod io;
mod phase;
#[cfg(test)]
mod tests;

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use aos_release_format::plan::{ReleasePlan, SurfaceRole};
use aos_release_format::platform::Platform;
use serde::{Deserialize, Serialize};

use crate::capture;
use crate::config::MaintainerConfig;
use crate::journal::Journal;

pub(super) use discovery::{DiscoveredRelease, ReleaseActivity, SelectionMode, discover_releases};
pub(super) use io::{
    cleanup_orphaned_staging_in, digest_string, next_retired_path, rename_noreplace,
    write_new_file, write_new_json,
};
pub(super) use phase::{Phase, destination_slug};

/// Exact schema identifier of the work-directory index.
pub(super) const WORK_INDEX: &str = "aos.release.work-index/v1";

/// Name of the index file at the root of every work directory.
const INDEX_FILE: &str = "release.toml";

/// Name of the single canonical exported release journal at the work root.
const JOURNAL_FILE: &str = "journal.jsonl";

/// Name of the SQLite 6-stage state ledger at the work root.
const STATE_DB_FILE: &str = "state.sqlite";

/// Contents of `release.toml`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ReleaseIndex {
    /// Exact index schema identifier.
    pub(super) schema_version: String,
    /// Registry the release publishes.
    pub(super) registry: String,
    /// Calendar release version.
    pub(super) version: String,
    /// Immutable release identity.
    pub(super) release_id: String,
    /// SHA-256 of the maintainer configuration bytes `new` read.
    pub(super) config_digest: String,
    /// RFC 3339 UTC creation time.
    pub(super) created_at: String,
    /// Work-relative path of the newest verified journal, once one exists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) latest_journal: Option<String>,
}

/// One release work directory.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct WorkDir {
    root: PathBuf,
}

impl WorkDir {
    /// Wraps a work directory path, made absolute against the current directory.
    ///
    /// # Errors
    /// Returns an error when the current directory cannot be determined.
    pub(super) fn new(root: &Path) -> Result<Self> {
        let root = if root.is_absolute() {
            root.to_path_buf()
        } else {
            std::env::current_dir()
                .context("resolving the work directory")?
                .join(root)
        };
        Ok(Self { root })
    }

    /// Selects `explicit`, or selects implicitly under `work_root` using `mode`.
    ///
    /// When `explicit` is `None` and more than one active release exists under
    /// `work_root`, fails closed listing every active release and instructing
    /// the operator to pass `--work <DIR>`.
    ///
    /// # Errors
    /// Returns an error when multiple active releases exist, no eligible
    /// release exists under `work_root`, or an explicit directory has no index.
    pub(super) fn select_with_mode(
        config: &MaintainerConfig,
        explicit: Option<&Path>,
        mode: SelectionMode,
    ) -> Result<Self> {
        let work = match explicit {
            Some(path) => Self::new(path)?,
            None => discovery::select_implicit(&config.work_root, mode)?,
        };
        if !work.index_path().exists() {
            bail!(
                "{} is not a release work directory (no {INDEX_FILE}); run aos maintain release new",
                work.root.display()
            );
        }
        Ok(work)
    }

    /// Returns the newest release directory under `work_root`, regardless of
    /// activity, for maintainer-wide contract discovery (`fitness`).
    ///
    /// # Errors
    /// Returns an error when `work_root` cannot be read or contains no releases.
    pub(super) fn newest_any(config: &MaintainerConfig) -> Result<Self> {
        let discovered = discover_releases(&config.work_root)?;
        discovered
            .into_iter()
            .next()
            .map(|entry| entry.work)
            .with_context(|| {
                format!(
                    "no release under {}; run aos maintain release new or pass --work",
                    config.work_root.display()
                )
            })
    }

    /// Returns the work directory root.
    pub(super) fn root(&self) -> &Path {
        &self.root
    }

    /// Returns a work-relative path joined onto the root.
    pub(super) fn join(&self, relative: impl AsRef<Path>) -> PathBuf {
        self.root.join(relative)
    }

    /// Returns the path of `release.toml`.
    pub(super) fn index_path(&self) -> PathBuf {
        self.join(INDEX_FILE)
    }

    /// Returns the path of the authoritative SQLite 6-stage state ledger (`state.sqlite`).
    pub(super) fn state_db(&self) -> PathBuf {
        self.join(STATE_DB_FILE)
    }

    /// Returns the path of the single canonical exported release journal (`journal.jsonl`).
    pub(super) fn journal(&self) -> PathBuf {
        self.join(JOURNAL_FILE)
    }

    /// Returns the audited emergency overrides directory (`overrides/`).
    pub(super) fn overrides_dir(&self) -> PathBuf {
        self.join("overrides")
    }

    /// Returns the revert provenance file path (`revert.json`).
    pub(super) fn revert_record(&self) -> PathBuf {
        self.join("revert.json")
    }

    /// Removes orphaned uncommitted `.tmp-*` (and legacy `.aos-release-*` /
    /// `.aos-container-finalize-stage-*`) staging directories across all local
    /// staging parents without ever following symlinks or modifying committed
    /// outputs.
    ///
    /// # Errors
    ///
    /// Returns an error if a staging parent cannot be read or an orphaned
    /// staging directory cannot be removed.
    pub(super) fn cleanup_orphaned_staging(&self) -> Result<usize> {
        let mut removed = cleanup_orphaned_staging_in(&self.root)?;
        for sub in ["images", "containers", "registry", "publish"] {
            let parent = self.join(sub);
            if !is_real_dir(&parent) {
                continue;
            }
            removed = removed.saturating_add(cleanup_orphaned_staging_in(&parent)?);
            // Walk one and two levels down for images/<platform>/ and containers/<repo>/<image>/
            if let Ok(entries) = std::fs::read_dir(&parent) {
                for entry in entries.flatten() {
                    let child = entry.path();
                    if is_real_dir(&child) {
                        removed = removed.saturating_add(cleanup_orphaned_staging_in(&child)?);
                        if sub == "containers"
                            && let Ok(grand_entries) = std::fs::read_dir(&child)
                        {
                            for grand in grand_entries.flatten() {
                                let grand_path = grand.path();
                                if is_real_dir(&grand_path) {
                                    removed = removed
                                        .saturating_add(cleanup_orphaned_staging_in(&grand_path)?);
                                }
                            }
                        }
                    }
                }
            }
        }
        Ok(removed)
    }

    /// Returns the derived plan request path.
    pub(super) fn request(&self) -> PathBuf {
        self.join("request.json")
    }

    /// Returns the frozen plan path.
    pub(super) fn plan(&self) -> PathBuf {
        self.join("plan.json")
    }

    /// Returns the exported contract path.
    pub(super) fn contract(&self) -> PathBuf {
        self.join("contract.json")
    }

    /// Returns the contributor-authorization copy bound by the plan.
    pub(super) fn contributor_authorization(&self) -> PathBuf {
        self.join("contributor-authorization.json")
    }

    /// Returns the operator-supplied clean authoring registry.
    pub(super) fn source_registry(&self) -> PathBuf {
        self.join("inputs/source-registry")
    }

    /// Returns the `step bootstrap` output of a first release on one surface.
    pub(super) fn bootstrap(&self, role: SurfaceRole) -> PathBuf {
        self.join(format!("bootstrap/{role}"))
    }

    /// Returns the legacy operator-supplied signed OCI release bundle path.
    pub(super) fn container(&self) -> PathBuf {
        self.join("inputs/container")
    }

    /// Returns the per-container work directory for a first-class planned OCI
    /// container, keyed by both repository and image to avoid collisions.
    pub(super) fn container_work(&self, repository: &str, image: &str) -> PathBuf {
        self.join("containers")
            .join(destination_slug(repository))
            .join(image)
    }

    /// Returns the finalized OCI bundle directory for a first-class planned container.
    pub(super) fn container_finalized(&self, repository: &str, image: &str) -> PathBuf {
        self.container_work(repository, image).join("finalized")
    }

    /// Returns the operator-supplied reviewed advisory disposition.
    pub(super) fn advisory_disposition(&self) -> PathBuf {
        self.join("inputs/advisory-disposition.json")
    }

    /// Returns the build evidence directory.
    pub(super) fn build(&self) -> PathBuf {
        self.join("build")
    }

    /// Returns the build report path.
    pub(super) fn build_report(&self) -> PathBuf {
        self.join("build/evidence/build-report.json")
    }

    /// Returns the SPDX document path.
    pub(super) fn sbom(&self) -> PathBuf {
        self.join("build/evidence/sbom.spdx.json")
    }

    /// Returns the build journal path.
    pub(super) fn build_journal(&self) -> PathBuf {
        self.join("build/release-journal.jsonl")
    }

    /// Returns the private finalize-image work directory of one image cell.
    pub(super) fn image_work(&self, platform: Platform, system_variant: &str) -> PathBuf {
        self.join("images")
            .join(platform.as_str())
            .join(system_variant)
    }

    /// Returns the prepared (and later finalized) isolated registry.
    pub(super) fn registry(&self) -> PathBuf {
        self.join("registry/prepared")
    }

    /// Returns the generated registry transaction.
    pub(super) fn transaction(&self) -> PathBuf {
        self.join("registry/transaction.json")
    }

    /// Returns the operator's recorded transaction acceptance.
    pub(super) fn transaction_acceptance(&self) -> PathBuf {
        self.join("registry/transaction-accepted.json")
    }

    /// Returns the registry finalization result.
    pub(super) fn registry_result(&self) -> PathBuf {
        self.join("registry/result.json")
    }

    /// Returns the signed static cache.
    pub(super) fn cache(&self) -> PathBuf {
        self.join("cache")
    }

    /// Returns the assembled payload directory.
    pub(super) fn assembled(&self) -> PathBuf {
        self.join("assembled")
    }

    /// Returns the finalized output directory.
    pub(super) fn finalized(&self) -> PathBuf {
        self.join("finalized")
    }

    /// Returns the multi-party manifest signing directory (`finalized/signing/`).
    pub(super) fn finalized_signing(&self) -> PathBuf {
        self.join("finalized/signing")
    }

    /// Returns the manifest threshold signing request path.
    pub(super) fn finalized_signing_request(&self) -> PathBuf {
        self.finalized_signing().join(
            aos_release_format::multiparty::ThresholdArtifactKind::ReleaseManifest
                .request_filename(),
        )
    }

    /// Returns the installed manifest signature share path for `key_id`.
    #[cfg(test)]
    pub(super) fn finalized_share(&self, key_id: &str) -> PathBuf {
        self.finalized_signing().join(
            aos_release_format::multiparty::ThresholdArtifactKind::ReleaseManifest
                .share_filename(key_id),
        )
    }

    /// Returns the closed signed bundle.
    pub(super) fn bundle(&self) -> PathBuf {
        self.join("finalized/bundle")
    }

    /// Returns the finalized journal.
    pub(super) fn finalized_journal(&self) -> PathBuf {
        self.join("finalized/release-journal.jsonl")
    }

    /// Returns the offline verification record.
    pub(super) fn verification(&self) -> PathBuf {
        self.join("verification.json")
    }

    /// Returns immutable upload evidence retained before a destination is published.
    pub(super) fn staged_upload(&self, destination: &str) -> PathBuf {
        self.join("publish")
            .join(destination_slug(destination))
            .join("uploaded")
    }

    /// Returns the durable evidence for an uploaded unpublished candidate.
    pub(super) fn staged_upload_record(&self, destination: &str) -> PathBuf {
        self.staged_upload(destination).join("staged-upload.json")
    }

    /// Returns the publication output of one destination.
    pub(super) fn published(&self, destination: &str) -> PathBuf {
        self.join("publish")
            .join(destination_slug(destination))
            .join("published")
    }

    /// Returns the publication directory of one destination.
    fn publication_root(&self, destination: &str) -> PathBuf {
        self.join("publish").join(destination_slug(destination))
    }

    /// Returns the public release record written by `step record`.
    pub(super) fn release_record(&self, destination: &str) -> PathBuf {
        self.publication_root(destination)
            .join("release-record.json")
    }

    /// Returns the immutable TUF metadata set written by `step tuf`.
    pub(super) fn tuf_metadata(&self, destination: &str) -> PathBuf {
        self.publication_root(destination).join("tuf/metadata")
    }

    /// Returns the surface TUF state the metadata versions were derived from.
    pub(super) fn surface_tuf_state(&self, destination: &str) -> PathBuf {
        self.publication_root(destination)
            .join("tuf/surface-state.json")
    }

    /// Returns the destination's multi-party TUF signing directory (`publish/<slug>/signing/`).
    pub(super) fn destination_signing(&self, destination: &str) -> PathBuf {
        self.publication_root(destination).join("signing")
    }

    /// Returns the frozen TUF signing parameters recorded when TUF signing requests were prepared.
    pub(super) fn tuf_signing_params(&self, destination: &str) -> PathBuf {
        self.destination_signing(destination)
            .join("tuf-params.json")
    }

    /// Returns the destination's multi-party timestamp signing directory
    /// (`publish/<slug>/signing/timestamp/`), retired as a unit on expiry.
    pub(super) fn timestamp_signing(&self, destination: &str) -> PathBuf {
        self.destination_signing(destination).join("timestamp")
    }

    /// Returns the pending timestamp signing request path.
    pub(super) fn timestamp_signing_request(&self, destination: &str) -> PathBuf {
        self.timestamp_signing(destination).join(
            aos_release_format::multiparty::ThresholdArtifactKind::TufTimestamp.request_filename(),
        )
    }

    /// Returns the served previous timestamp captured when timestamp signing was prepared.
    pub(super) fn timestamp_signing_previous(&self, destination: &str) -> PathBuf {
        self.timestamp_signing(destination)
            .join("previous-timestamp.json")
    }

    /// Returns the current timestamp attempt of a destination.
    ///
    /// Everything derived from one signed timestamp lives here, so an expired
    /// or superseded attempt is retired with a single rename.
    pub(super) fn timestamp_attempt(&self, destination: &str) -> PathBuf {
        self.publication_root(destination).join("timestamp")
    }

    /// Returns the timestamp the surface served when the attempt was signed.
    pub(super) fn previous_timestamp(&self, destination: &str) -> PathBuf {
        self.timestamp_attempt(destination)
            .join("previous-timestamp.json")
    }

    /// Returns the timestamp signed by `step timestamp refresh`.
    pub(super) fn refreshed_timestamp(&self, destination: &str) -> PathBuf {
        self.timestamp_attempt(destination).join("timestamp.json")
    }

    /// Returns the complete surface written by `step compose-surface`.
    pub(super) fn composed_surface(&self, destination: &str) -> PathBuf {
        self.timestamp_attempt(destination).join("surface")
    }

    /// Returns the immutable overlay `step publish --surface` uploads.
    pub(super) fn surface_overlay(&self, destination: &str) -> PathBuf {
        self.timestamp_attempt(destination).join("overlay")
    }

    /// Returns the output of `step timestamp publish`.
    pub(super) fn timestamp_publication(&self, destination: &str) -> PathBuf {
        self.timestamp_attempt(destination).join("published")
    }

    /// Returns one destination's publication receipt.
    pub(super) fn publication_receipt(&self, destination: &str) -> PathBuf {
        self.published(destination).join("receipt.json")
    }

    /// Returns one destination's qualification directory for a phase.
    pub(super) fn phase(&self, destination: &str, phase: Phase) -> PathBuf {
        self.join("qualification")
            .join(destination_slug(destination))
            .join(phase.directory_name())
    }

    /// Returns one destination's channel evidence directory.
    pub(super) fn channels(&self, destination: &str) -> PathBuf {
        self.join("channels").join(destination_slug(destination))
    }

    /// Returns the channel-advance output of one ring.
    pub(super) fn ring(&self, destination: &str, ring: u16) -> PathBuf {
        self.channels(destination).join(format!("ring-{ring}"))
    }

    /// Returns the channel receipt of one ring.
    pub(super) fn ring_receipt(&self, destination: &str, ring: u16) -> PathBuf {
        self.ring(destination, ring).join("channel-receipt.json")
    }

    /// Returns the completion output of one destination.
    pub(super) fn completion(&self, destination: &str) -> PathBuf {
        self.channels(destination).join("complete")
    }

    /// Returns one reviewer's completion approval of a destination.
    pub(super) fn completion_approval(&self, destination: &str, key_id: &str) -> PathBuf {
        self.channels(destination)
            .join(format!("completion-{key_id}.json"))
    }

    /// Returns the terminal abort evidence directory.
    pub(super) fn abort_dir(&self) -> PathBuf {
        self.join("abort")
    }

    /// Returns the terminal abort journal path.
    pub(super) fn abort_journal(&self) -> PathBuf {
        self.abort_dir().join("release-journal.jsonl")
    }

    /// Returns a work-relative display string for `path`.
    pub(super) fn relative(&self, path: &Path) -> String {
        path.strip_prefix(&self.root)
            .unwrap_or(path)
            .display()
            .to_string()
    }

    /// Reads and validates `release.toml`.
    ///
    /// # Errors
    /// Returns an error for an unreadable, malformed, or foreign index.
    pub(super) fn read_index(&self) -> Result<ReleaseIndex> {
        let bytes = capture::control_file(&self.index_path(), "release index")?;
        let text = std::str::from_utf8(&bytes).context("release index is not UTF-8")?;
        let index: ReleaseIndex = toml::from_str(text).context("parsing release index")?;
        if index.schema_version != WORK_INDEX {
            bail!("unsupported release index schema: {}", index.schema_version);
        }
        Ok(index)
    }

    /// Creates `release.toml`; the index must not exist yet.
    ///
    /// # Errors
    /// Returns an error when the index exists or cannot be written.
    pub(super) fn create_index(&self, index: &ReleaseIndex) -> Result<()> {
        write_new_file(&self.index_path(), toml::to_string(index)?.as_bytes())
    }

    /// Exports `journal` as the single canonical `<work>/journal.jsonl` and
    /// records it in `release.toml`.
    ///
    /// When `journal` exists on disk and differs from `<work>/journal.jsonl`,
    /// its exact canonical bytes are written atomically to `<work>/journal.jsonl`
    /// as a regular file (replacing any legacy symlink). The index is rewritten
    /// through a synced temporary file and an atomic rename.
    ///
    /// # Errors
    /// Returns an error when the index cannot be read or rewritten, or when
    /// exporting `journal.jsonl` fails.
    pub(super) fn record_latest_journal(&self, journal: &Path) -> Result<()> {
        let canonical_journal = self.journal();
        let relative = if journal.is_file() {
            if journal != canonical_journal {
                let bytes = capture::control_file(journal, "release journal")?;
                // Replace any legacy symlink with the authoritative regular file.
                if canonical_journal
                    .symlink_metadata()
                    .is_ok_and(|meta| meta.file_type().is_symlink())
                {
                    let _ = std::fs::remove_file(&canonical_journal);
                }
                io::replace_file(&canonical_journal, &bytes)?;
            }
            JOURNAL_FILE.to_owned()
        } else {
            self.relative(journal)
        };

        let mut index = self.read_index()?;
        if index.latest_journal.as_deref() == Some(relative.as_str()) {
            return Ok(());
        }
        index.latest_journal = Some(relative);
        io::replace_file(&self.index_path(), toml::to_string(&index)?.as_bytes())
    }

    /// Ensures `<work>/journal.jsonl` is materialized on disk when a verified
    /// journal exists in `<work>/state.sqlite` or legacy candidates, returning
    /// the path to pass to leaf commands.
    ///
    /// Handles crash recovery where `state.sqlite` committed entries before
    /// `<work>/journal.jsonl` was exported.
    ///
    /// # Errors
    ///
    /// Returns an error if verifying the journal or exporting `journal.jsonl`
    /// fails.
    pub(super) fn ensure_journal_exported(&self, plan: &ReleasePlan) -> Result<Option<PathBuf>> {
        let Some((path, journal)) = self.latest_journal(plan)? else {
            return Ok(None);
        };
        let canonical_journal = self.journal();
        let needs_export = match std::fs::symlink_metadata(&canonical_journal) {
            Ok(meta) => !meta.file_type().is_file() || path != canonical_journal,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("inspecting {}", self.relative(&canonical_journal)));
            }
        };
        if needs_export {
            if canonical_journal
                .symlink_metadata()
                .is_ok_and(|meta| meta.file_type().is_symlink())
            {
                let _ = std::fs::remove_file(&canonical_journal);
            }
            io::replace_file(&canonical_journal, &journal.bytes)?;
            self.record_latest_journal(&canonical_journal)?;
        }
        Ok(Some(canonical_journal))
    }

    /// Returns the authoritative verified release journal from
    /// `<work>/state.sqlite` or the single exported `<work>/journal.jsonl`.
    ///
    /// When both `state.sqlite` and `<work>/journal.jsonl` exist, verifies
    /// strict prefix consistency so a tampered or diverging file fails closed.
    /// Falls back to scanning legacy work-directory journal locations (picking
    /// the longest verified chain and failing closed on any divergence) only
    /// for pre-SQLite work directories that have not yet exported
    /// `<work>/journal.jsonl`.
    ///
    /// # Errors
    /// Returns an error for an unreadable, invalid, symlinked, diverging, or
    /// foreign journal.
    pub(super) fn latest_journal(&self, plan: &ReleasePlan) -> Result<Option<(PathBuf, Journal)>> {
        let db_journal = if let Some(db) =
            crate::workflow::state_db::StateDb::open_read_only(&self.state_db())?
        {
            db.load_journal(plan)?
        } else {
            None
        };

        let exported_path = self.journal();
        let exported_journal = match std::fs::symlink_metadata(&exported_path) {
            Ok(meta) if meta.file_type().is_file() => {
                let journal = Journal::read(&exported_path, "release journal")
                    .with_context(|| format!("reading {}", self.relative(&exported_path)))?;
                aos_release_format::verify::verify_journal_for_plan(plan, &journal.entries)
                    .with_context(|| format!("verifying {}", self.relative(&exported_path)))?;
                Some(journal)
            }
            Ok(meta) if meta.file_type().is_symlink() && db_journal.is_none() => {
                // Pre-SQLite work directories used a `journal.jsonl` convenience symlink;
                // ignore it here and scan regular legacy candidate files with divergence checks.
                None
            }
            Ok(_) => {
                bail!("{} must be a regular file", self.relative(&exported_path));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("inspecting {}", self.relative(&exported_path)));
            }
        };

        if let (Some(db_j), Some(file_j)) = (&db_journal, &exported_journal) {
            if db_j.bytes.len() >= file_j.bytes.len() {
                if !db_j.bytes.starts_with(&file_j.bytes) {
                    bail!(
                        "{} diverges from committed state.sqlite journal",
                        self.relative(&exported_path)
                    );
                }
            } else if !file_j.bytes.starts_with(&db_j.bytes) {
                bail!(
                    "{} diverges from committed state.sqlite journal",
                    self.relative(&exported_path)
                );
            }
        }

        match (db_journal, exported_journal) {
            (Some(db_j), Some(file_j)) => {
                let newest = if file_j.entries.len() > db_j.entries.len() {
                    file_j
                } else {
                    db_j
                };
                Ok(Some((exported_path, newest)))
            }
            (Some(db_j), None) => Ok(Some((exported_path, db_j))),
            (None, Some(file_j)) => Ok(Some((exported_path, file_j))),
            (None, None) => self.latest_legacy_journal(plan),
        }
    }

    /// Scans all legacy candidate journal paths, verifies every present
    /// candidate against `plan`, selects the longest verified chain, and fails
    /// closed if any shorter or equal-length candidate diverges from it.
    fn latest_legacy_journal(&self, plan: &ReleasePlan) -> Result<Option<(PathBuf, Journal)>> {
        let mut candidates = Vec::new();
        let mut push_unique = |path: PathBuf| {
            if !candidates.contains(&path) {
                candidates.push(path);
            }
        };
        if let Ok(index) = self.read_index()
            && let Some(rel) = index.latest_journal
        {
            let indexed = self.join(rel);
            if indexed != self.journal() {
                push_unique(indexed);
            }
        }
        push_unique(self.build_journal());
        push_unique(self.finalized_journal());
        for destination in &plan.destinations {
            push_unique(
                self.published(&destination.name)
                    .join("release-journal.jsonl"),
            );
            for ring in 1..=destination.rings.len() {
                let Ok(ring_u16) = u16::try_from(ring) else {
                    break;
                };
                push_unique(
                    self.ring(&destination.name, ring_u16)
                        .join("release-journal.jsonl"),
                );
            }
            push_unique(
                self.completion(&destination.name)
                    .join("release-journal.jsonl"),
            );
        }
        push_unique(self.abort_journal());

        let mut verified: Vec<(PathBuf, Journal)> = Vec::new();
        for candidate in candidates {
            let meta = match std::fs::symlink_metadata(&candidate) {
                Ok(meta) => meta,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => {
                    return Err(error)
                        .with_context(|| format!("inspecting {}", self.relative(&candidate)));
                }
            };
            if !meta.file_type().is_file() {
                bail!("{} must be a regular file", self.relative(&candidate));
            }
            let rel = self.relative(&candidate);
            let journal = Journal::read(&candidate, "release journal")
                .with_context(|| format!("reading {rel}"))?;
            aos_release_format::verify::verify_journal_for_plan(plan, &journal.entries)
                .with_context(|| format!("verifying {rel}"))?;
            verified.push((candidate, journal));
        }

        let Some((best_index, _)) = verified
            .iter()
            .enumerate()
            .max_by_key(|(_, (_, journal))| (journal.entries.len(), journal.bytes.len()))
        else {
            return Ok(None);
        };

        let (best_path, best_journal) = &verified[best_index];
        for (other_path, other_journal) in &verified {
            if !best_journal.bytes.starts_with(&other_journal.bytes) {
                bail!(
                    "release journals {} and {} diverge",
                    self.relative(other_path),
                    self.relative(best_path)
                );
            }
        }

        Ok(Some(verified.swap_remove(best_index)))
    }
}

/// Returns whether `path` is a real directory (not a symlink to a directory).
fn is_real_dir(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_dir())
}
