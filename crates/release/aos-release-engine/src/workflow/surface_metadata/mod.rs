//! TUF metadata, release record, and timestamp of a destination's publication.
//!
//! The first destination published on a surface carries that surface's TUF
//! metadata for the release: an immutable metadata set at the surface's next
//! versions, a timestamp pointing at its snapshot, and, on the production
//! surface, the public release record. A later destination on the same
//! surface reuses the publication and carries none of these.
//!
//! The driver runs, in order:
//!
//! ```text
//! [production] step record          publish/<slug>/release-record.json
//! step tuf                          publish/<slug>/tuf/metadata/
//! step timestamp refresh            publish/<slug>/timestamp/timestamp.json
//! step compose-surface              publish/<slug>/timestamp/{surface,overlay}/
//! step publish --surface overlay    (immutable metadata, manifest, record)
//! step timestamp publish            publish/<slug>/timestamp/published/
//! ```
//!
//! `step publish` uploads everything but `tuf/timestamp.json`; `step timestamp
//! publish` then replaces the surface's timestamp over exactly its previous
//! version, so readers move to the new snapshot only once every file it names
//! is served.
//!
//! Versions come from the surface's anonymous read-back, never from local
//! counters. With `tuf/timestamp.json` at version `N` naming snapshot `S`, the
//! new targets, delegated, and snapshot metadata all take version `M + 1`,
//! where `M` is the highest non-root version `S` describes (at least `S`
//! itself), and the new timestamp takes version `N + 1` in the new-snapshot
//! continuity mode. A surface without TUF metadata starts at version 1.
//! Versions past `M` that a surface already serves as immutable targets or
//! snapshot metadata belong to a release whose publication committed but
//! whose timestamp never moved; the new set skips past them, because an
//! immutable path can never take different bytes.
//! Using one version for every role keeps each role strictly increasing
//! across releases whatever their release classes.
//!
//! ```json
//! {"destination":"production/candidate","metadata_version":44,
//!  "schema_version":"aos.release.surface-tuf-state/v1",
//!  "snapshot_version":44,"surface_identity":"cdn-2026-09","timestamp_version":86}
//! ```

mod facts;
mod overlay;
mod tuf;

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use anyhow::{Context as _, Result, bail};
use aos_release_coordinator::readback;
use aos_release_format::canonical;
use aos_release_format::plan::{PlannedDestination, PlannedSurface, ReleasePlan, SurfaceKind};
use aos_release_format::signing::SignerRole;
use aos_release_format::tuf::{TimestampMetadataV1, TufEnvelopeV1, TufRole};
use serde::{Deserialize, Serialize};

use self::facts::SurfaceTufState;
pub(super) use self::facts::facts;
#[cfg(test)]
use self::facts::{missing_config, next_timestamp_version};
use super::super::access::{self, SignerNeed};
use super::super::config::{MaintainerConfig, TufConfig};
use super::keys;
use super::steps::Driver;
use super::workdir::{self, WorkDir};

/// Exact schema identifier of the recorded surface TUF state.
const SURFACE_TUF_STATE: &str = "aos.release.surface-tuf-state/v1";

/// Exact schema identifier of frozen multi-party TUF signing parameters.
const TUF_SIGNING_PARAMS: &str = "aos.release.tuf-signing-params/v1";

/// Path of the surface's mutable timestamp pointer.
const TIMESTAMP_PATH: &str = "tuf/timestamp.json";

/// Largest TUF pointer or snapshot read back from a surface.
const MAX_METADATA_BYTES: usize = 1024 * 1024;

/// Most consecutive abandoned metadata versions skipped before failing.
const MAX_ABANDONED_VERSIONS: u64 = 64;

/// Validity of the top-level and delegated targets metadata.
const TARGETS_VALIDITY: Duration = Duration::from_secs(365 * 24 * 60 * 60);

/// Validity of the snapshot; timestamp renewals can extend freshness only
/// until the snapshot they point at expires.
const SNAPSHOT_VALIDITY: Duration = Duration::from_secs(90 * 24 * 60 * 60);

/// Validity of a signed timestamp: the 48-hour maximum the TUF policy allows.
const TIMESTAMP_VALIDITY: Duration = Duration::from_secs(48 * 60 * 60);

/// Frozen parameters captured when multi-party TUF signing requests are prepared
/// so round 2 (snapshot) and final assembly reproduce the exact signed bytes.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct TufSigningParams {
    schema_version: String,
    state: SurfaceTufState,
    targets_version: u64,
    delegated_version: u64,
    snapshot_version: u64,
    targets_expires: String,
    delegated_expires: String,
    snapshot_expires: String,
    prepared_at: String,
}

/// TUF bytes a surface serves anonymously.
struct ServedTuf {
    /// `tuf/timestamp.json`, when served.
    timestamp: Option<Vec<u8>>,
    /// The snapshot the timestamp names, when requested.
    snapshot: Option<Vec<u8>>,
}

/// Paths of one immutable TUF metadata set written by `step tuf`.
struct MetadataFiles {
    root: PathBuf,
    targets: PathBuf,
    delegated: PathBuf,
    snapshot: PathBuf,
}

impl MetadataFiles {
    /// Finds the single `<version>.<role>.json` file of each role in `directory`.
    fn find(directory: &Path, plan: &ReleasePlan) -> Result<Self> {
        let delegated_role = TufRole::for_release(plan.release_class).as_str();
        let mut found: [Option<PathBuf>; 4] = Default::default();
        for entry in fs::read_dir(directory)
            .with_context(|| format!("reading TUF metadata {}", directory.display()))?
        {
            let entry = entry?;
            let file_name = entry.file_name();
            let Some((version, role)) = file_name
                .to_str()
                .and_then(|name| name.strip_suffix(".json"))
                .and_then(|name| name.split_once('.'))
            else {
                bail!("unexpected TUF metadata file {}", entry.path().display());
            };
            if version.parse::<u64>().is_err() {
                bail!("unexpected TUF metadata file {}", entry.path().display());
            }
            let slot = match role {
                "root" => 0,
                "targets" => 1,
                role if role == delegated_role => 2,
                "snapshot" => 3,
                _ => bail!("unexpected TUF metadata file {}", entry.path().display()),
            };
            if found[slot].replace(entry.path()).is_some() {
                bail!("{} holds more than one {role} file", directory.display());
            }
        }
        let [Some(root), Some(targets), Some(delegated), Some(snapshot)] = found else {
            bail!("{} is not a complete TUF metadata set", directory.display());
        };
        Ok(Self {
            root,
            targets,
            delegated,
            snapshot,
        })
    }
}

impl Driver<'_> {
    /// Reads the surface's served timestamp (and its snapshot) anonymously.
    async fn served_tuf(
        &self,
        destination: &PlannedDestination,
        with_snapshot: bool,
    ) -> Result<ServedTuf> {
        let session = self.session;
        let planned = session.plan.surface(destination.surface)?;
        let client = access::connect_with_direct_upload_and_hub(
            &session.plan,
            destination.surface,
            None,
            Some(&session.config_path),
            session.hub.as_deref(),
            SignerNeed::None,
            aos_hub_client::DirectUploadOptions::default(),
        )
        .await?;
        client.verify_identity().await?;

        let public = readback::public_client()?;
        let base = public_base(planned, &session.plan.registry)?;
        let timestamp =
            readback::fetch_small(&public, &base, TIMESTAMP_PATH, MAX_METADATA_BYTES).await?;
        let snapshot = match (&timestamp, with_snapshot) {
            (Some(bytes), true) => {
                let described = parse_timestamp(bytes, "served TUF timestamp")?;
                let path = format!("tuf/{}", described.signed.snapshot.path);
                Some(
                    readback::fetch_small(&public, &base, &path, MAX_METADATA_BYTES)
                        .await?
                        .with_context(|| format!("surface serves no {path}"))?,
                )
            }
            _ => None,
        };
        client.verify_identity().await?;
        Ok(ServedTuf {
            timestamp,
            snapshot,
        })
    }

    /// Returns the highest metadata version at or after `served` that the
    /// surface already occupies.
    ///
    /// The timestamp names only the snapshot readers trust. A release whose
    /// publication committed before its timestamp moved leaves later targets
    /// and snapshot files behind, and those immutable paths cannot be reused.
    async fn last_occupied_version(
        &self,
        destination: &PlannedDestination,
        served: u64,
    ) -> Result<u64> {
        let session = self.session;
        let planned = session.plan.surface(destination.surface)?;
        let public = readback::public_client()?;
        let base = public_base(planned, &session.plan.registry)?;

        let mut occupied = served;
        for _ in 0..MAX_ABANDONED_VERSIONS {
            let next = occupied
                .checked_add(1)
                .context("surface TUF metadata version overflowed")?;
            if !version_is_occupied(&public, &base, next).await? {
                return Ok(occupied);
            }
            self.printer.info(&format!(
                "Skipping TUF metadata version {next}, which an unfinished release already occupies"
            ));
            occupied = next;
        }
        bail!("surface holds more than {MAX_ABANDONED_VERSIONS} abandoned TUF metadata versions")
    }
}

/// Reports whether the surface serves targets or snapshot metadata at `version`.
async fn version_is_occupied(
    public: &reqwest::Client,
    base: &url::Url,
    version: u64,
) -> Result<bool> {
    for role in ["targets", "snapshot"] {
        let path = format!("tuf/{version}.{role}.json");
        if readback::fetch_small(public, base, &path, MAX_METADATA_BYTES)
            .await?
            .is_some()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Returns the anonymous read-back root of a surface's registry objects.
///
/// Hub objects live below `<hub>/<registry>/`; a static surface's read-back
/// origin is the registry root itself.
fn public_base(planned: &PlannedSurface, registry: &str) -> Result<url::Url> {
    match planned.kind {
        SurfaceKind::Hub => readback::base_url(&format!(
            "{}/{registry}",
            planned.origin.trim_end_matches('/')
        )),
        SurfaceKind::Static => readback::base_url(planned.readback()),
    }
}

/// Returns the `[tuf]` trust inputs the TUF steps need.
fn require_tuf(config: &MaintainerConfig) -> Result<&TufConfig> {
    config
        .tuf
        .as_ref()
        .context("maintainer configuration has no [tuf] section")
}

/// Returns `KEY_ID=PATH` for exactly a role's threshold of configured keys.
fn threshold_specs(config: &MaintainerConfig, role: SignerRole) -> Result<Vec<String>> {
    Ok(keys::threshold(config, role)?
        .iter()
        .map(keys::spec)
        .collect())
}

/// Returns the version the attempt's timestamp replaces on the surface.
fn previous_version(refreshed: &Path) -> Result<u64> {
    let bytes = super::super::capture::control_file(refreshed, "refreshed TUF timestamp")?;
    parse_timestamp(&bytes, "refreshed TUF timestamp")?
        .signed
        .version
        .checked_sub(1)
        .context("refreshed TUF timestamp has version zero")
}

/// Parses a canonical signed timestamp envelope.
fn parse_timestamp(bytes: &[u8], label: &str) -> Result<TufEnvelopeV1<TimestampMetadataV1>> {
    canonical::require_canonical(bytes, label)?;
    canonical::from_slice(bytes, label)
}

/// Reads frozen multi-party TUF signing parameters from `publish/<slug>/signing/tuf-params.json`.
fn read_tuf_signing_params(path: &Path) -> Result<TufSigningParams> {
    let bytes = super::super::capture::control_file(path, "TUF signing parameters")?;
    canonical::require_canonical(&bytes, "TUF signing parameters")?;
    let params: TufSigningParams = canonical::from_slice(&bytes, "TUF signing parameters")?;
    if params.schema_version != TUF_SIGNING_PARAMS {
        bail!(
            "unsupported TUF signing parameters schema: {}",
            params.schema_version
        );
    }
    Ok(params)
}

/// Returns `now + validity`.
fn later(now: SystemTime, validity: Duration) -> Result<SystemTime> {
    now.checked_add(validity)
        .context("metadata expiry overflowed the clock")
}

/// Creates the parent directory of a leaf output.
fn create_parent(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    Ok(())
}

/// Moves `path` to the first free `<name>.retired-<n>` beside it.
fn retire(work: &WorkDir, path: &Path, printer: &aos_cli_ui::output::Printer) -> Result<()> {
    let parent = path.parent().context("retired path has no parent")?;
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .context("retired path has no UTF-8 name")?;
    let target = (1..=u32::MAX)
        .map(|attempt| parent.join(format!("{name}.retired-{attempt}")))
        .find(|candidate| !candidate.exists())
        .context("no free retired-attempt name")?;
    workdir::rename_noreplace(path, &target)?;
    printer.info(&format!(
        "Retired {} to {}; it will be signed again",
        work.relative(path),
        work.relative(&target)
    ));
    Ok(())
}

#[cfg(test)]
mod tests {
    use aos_release_format::digest::Sha256Digest;
    use aos_release_format::plan::ReleaseClass;
    use aos_release_format::registry::EXPERIMENTAL_REGISTRY;
    use aos_release_format::tuf::{
        RootMetadataV1, TUF_ROOT_V1, TUF_SPEC_VERSION, canonical_targets_metadata,
        immutable_snapshot_metadata, timestamp_metadata,
    };

    use super::*;

    /// Returns canonical bytes of a served timestamp at `version` and its snapshot.
    fn served(
        version: u64,
        snapshot_version: u64,
        targets_version: u64,
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        let root = TufEnvelopeV1 {
            signed: RootMetadataV1 {
                schema_version: TUF_ROOT_V1.to_owned(),
                spec_version: TUF_SPEC_VERSION.to_owned(),
                registry: EXPERIMENTAL_REGISTRY.to_owned(),
                version: 3,
                expires: "2030-01-01T00:00:00Z".to_owned(),
                consistent_snapshot: true,
                keys: Vec::new(),
                roles: Vec::new(),
            },
            signatures: Vec::new(),
        };
        let targets = TufEnvelopeV1 {
            signed: canonical_targets_metadata(
                EXPERIMENTAL_REGISTRY,
                targets_version,
                "2030-01-01T00:00:00Z".to_owned(),
            )?,
            signatures: Vec::new(),
        };
        let delegated = TufEnvelopeV1 {
            signed: aos_release_format::tuf::delegated_release_metadata(
                EXPERIMENTAL_REGISTRY,
                snapshot_version,
                "2030-01-01T00:00:00Z".to_owned(),
                aos_release_format::tuf::TufReleaseTargetV1 {
                    path: "releases/edge/2026.9.0/release-manifest.json".to_owned(),
                    release_id: "release-2026.9.0".to_owned(),
                    release_class: ReleaseClass::Edge,
                    manifest_digest: Sha256Digest::of_bytes("manifest"),
                    length: 10,
                    record: None,
                },
            )?,
            signatures: Vec::new(),
        };
        let snapshot = TufEnvelopeV1 {
            signed: immutable_snapshot_metadata(
                EXPERIMENTAL_REGISTRY,
                snapshot_version,
                "2030-01-01T00:00:00Z".to_owned(),
                &root,
                &targets,
                &delegated,
            )?,
            signatures: Vec::new(),
        };
        let timestamp = TufEnvelopeV1 {
            signed: timestamp_metadata(
                EXPERIMENTAL_REGISTRY,
                version,
                "2029-12-30T00:00:00Z".to_owned(),
                "2029-12-31T00:00:00Z".to_owned(),
                &snapshot,
            )?,
            signatures: Vec::new(),
        };
        Ok((
            canonical::to_vec(&timestamp)?,
            canonical::to_vec(&snapshot)?,
        ))
    }

    fn state(timestamp: Option<&[u8]>, snapshot: Option<&[u8]>) -> Result<SurfaceTufState> {
        SurfaceTufState::from_served(
            EXPERIMENTAL_REGISTRY,
            "production/edge",
            "cdn-2026-09",
            timestamp,
            snapshot,
        )
    }

    #[tokio::test]
    async fn abandoned_targets_or_snapshot_metadata_occupies_its_version() -> Result<()> {
        let root = tempfile::tempdir()?;
        std::fs::create_dir_all(root.path().join("tuf"))?;
        std::fs::write(root.path().join("tuf/1.root.json"), b"root")?;
        std::fs::write(root.path().join("tuf/1.targets.json"), b"targets")?;
        std::fs::write(root.path().join("tuf/2.snapshot.json"), b"snapshot")?;
        let base = readback::base_url(&format!("file://{}", root.path().display()))?;
        let public = readback::public_client()?;

        assert!(version_is_occupied(&public, &base, 1).await?);
        assert!(version_is_occupied(&public, &base, 2).await?);
        // A root file alone never claims a release version.
        assert!(!version_is_occupied(&public, &base, 3).await?);
        Ok(())
    }

    #[test]
    fn a_surface_without_tuf_metadata_starts_at_version_one() -> Result<()> {
        let empty = state(None, None)?;
        assert_eq!(empty.timestamp_version, 0);
        assert_eq!(empty.next_metadata_version()?, 1);
        assert_eq!(next_timestamp_version(None)?, 1);
        Ok(())
    }

    #[test]
    fn a_surface_at_timestamp_version_n_produces_n_plus_one() -> Result<()> {
        let (timestamp, snapshot) = served(86, 44, 43)?;
        let observed = state(Some(&timestamp), Some(&snapshot))?;
        assert_eq!(observed.timestamp_version, 86);
        assert_eq!(observed.snapshot_version, 44);
        assert_eq!(observed.next_metadata_version()?, 45);
        assert_eq!(next_timestamp_version(Some(&timestamp))?, 87);
        Ok(())
    }

    #[test]
    fn metadata_versions_advance_past_every_served_non_root_role() -> Result<()> {
        // A targets version above the snapshot's still bounds the next version;
        // the root's version (3) never does.
        let (timestamp, snapshot) = served(2, 1, 9)?;
        assert_eq!(
            state(Some(&timestamp), Some(&snapshot))?.next_metadata_version()?,
            10
        );
        Ok(())
    }

    #[test]
    fn served_snapshots_must_match_the_timestamp_description() -> Result<()> {
        let (timestamp, _) = served(86, 44, 43)?;
        let (_, other) = served(86, 45, 43)?;
        assert!(state(Some(&timestamp), Some(&other)).is_err());
        assert!(state(Some(&timestamp), None).is_err());
        assert!(
            SurfaceTufState::from_served(
                "andyl/main",
                "production/edge",
                "cdn-2026-09",
                Some(&timestamp),
                Some(&served(86, 44, 43)?.1),
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn missing_tuf_configuration_is_named() -> Result<()> {
        let fixture = super::super::testing::config_fixture()?;
        let mut config = fixture.config.clone();
        assert!(
            missing_config(&config, ReleaseClass::Edge).is_some_and(|key| key.starts_with("[tuf]"))
        );

        config.tuf = Some(TufConfig {
            root: fixture.directory.path().join("root.json"),
            trusted_root_keys: vec!["root-v1=/keys/root-v1.pub".to_owned()],
            trusted_root_threshold: 1,
        });
        assert_eq!(missing_config(&config, ReleaseClass::Edge), None);
        assert_eq!(
            missing_config(&config, ReleaseClass::Stable).as_deref(),
            Some("[signer.roles.tuf-stable]")
        );

        config.signer.roles.remove("tuf-snapshot");
        assert_eq!(
            missing_config(&config, ReleaseClass::Edge).as_deref(),
            Some("[signer.roles.tuf-snapshot]")
        );
        Ok(())
    }
}
