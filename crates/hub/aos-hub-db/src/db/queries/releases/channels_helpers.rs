//! Channels helpers in the releases capability.

use super::*;

/// Strips the canonical `release-` or `aos-` bundle prefix to match the bare
/// Git release tag stored in `releases.semver`.
#[must_use]
pub(in crate::db) fn normalize_release_semver(value: &str) -> &str {
    value
        .strip_prefix("release-")
        .or_else(|| value.strip_prefix("aos-"))
        .unwrap_or(value)
}

/// Parses a release version for monotonic channel-floor comparisons.
///
/// Accepts standard SemVer (`1.2.3`, `2026.10.0-rc.1`), canonical `aos-` and
/// `release-` bundle release identifiers (`aos-2026.9.0-rc.1`,
/// `release-2026.12.0-dev.20261217.1`), and CalVer-style dotted numeric
/// triples with zero-padded month or patch components such as `2026.03.0` or
/// `release-2026.03.0`, normalizing leading zeros on numeric core components so
/// monotonic ordering matches SemVer precedence.
///
/// # Errors
///
/// Returns an error if `value` cannot be parsed as a valid version.
pub(in crate::db) fn parse_monotonic_release_version(value: &str) -> Result<semver::Version> {
    let candidate = normalize_release_semver(value);
    if let Ok(version) = semver::Version::parse(candidate) {
        return Ok(version);
    }
    let (core_and_pre, build) = match candidate.split_once('+') {
        Some((left, right)) => (left, Some(right)),
        None => (candidate, None),
    };
    let (core, pre) = match core_and_pre.split_once('-') {
        Some((left, right)) => (left, Some(right)),
        None => (core_and_pre, None),
    };
    let mut parts = core.split('.');
    let (Some(major), Some(minor), Some(patch), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        bail!("invalid release version '{value}'");
    };
    let normalize = |component: &str| -> Result<u64> {
        if component.is_empty() || !component.bytes().all(|byte| byte.is_ascii_digit()) {
            bail!("invalid numeric version component '{component}'");
        }
        component
            .parse::<u64>()
            .with_context(|| format!("version component '{component}' overflowed"))
    };
    let mut normalized = format!(
        "{}.{}.{}",
        normalize(major)?,
        normalize(minor)?,
        normalize(patch)?
    );
    if let Some(pre) = pre {
        normalized.push('-');
        normalized.push_str(pre);
    }
    if let Some(build) = build {
        normalized.push('+');
        normalized.push_str(build);
    }
    semver::Version::parse(&normalized)
        .with_context(|| format!("invalid release version '{value}'"))
}

impl Database {
    // -- anti-rollback floors ------------------------------------------------

    pub(in crate::db) async fn channel_floor_advance_statements(
        &self,
        registry_id: i64,
        channel_name: &str,
        frontier: &str,
    ) -> Result<Vec<CheckedStatement>> {
        let frontier_version = parse_monotonic_release_version(frontier)
            .with_context(|| format!("channel '{channel_name}' has invalid frontier"))?;
        let mut statements = Vec::new();
        let floor = self.channel_floor(registry_id, channel_name).await?;
        if let Some(floor) = floor {
            let floor_version = parse_monotonic_release_version(&floor).with_context(|| {
                format!("channel '{channel_name}' has an invalid recorded floor")
            })?;
            anyhow::ensure!(
                frontier_version >= floor_version,
                "channel '{channel_name}' frontier {frontier} is below the recorded floor {floor}: refusing rollback"
            );
            statements.push(CheckedStatement::exact(
                "DELETE FROM channel_floors
                 WHERE registry_id = ?1 AND channel = ?2 AND floor = ?3",
                vals![registry_id, channel_name, floor].to_vec(),
                1,
            ));
        }
        statements.push(CheckedStatement::exact(
            "INSERT INTO channel_floors (registry_id, channel, floor)
             VALUES (?1, ?2, ?3)",
            vals![registry_id, channel_name, frontier].to_vec(),
            1,
        ));
        Ok(statements)
    }

    pub(in crate::db) async fn channel_floor_guard_statements(
        &self,
        registry_id: i64,
        channels: &[ChannelSummary],
    ) -> Result<Vec<CheckedStatement>> {
        let mut statements = Vec::new();
        let mut names = std::collections::BTreeSet::new();
        for channel in channels {
            anyhow::ensure!(
                names.insert(channel.name.as_str()),
                "snapshot repeats channel '{}'",
                channel.name
            );
            let Some(frontier) = channel.frontier.as_deref() else {
                continue;
            };
            statements.extend(
                self.channel_floor_advance_statements(registry_id, &channel.name, frontier)
                    .await?,
            );
        }
        Ok(statements)
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::{Database, parse_monotonic_release_version};

    #[test]
    fn parse_monotonic_release_version_accepts_canonical_release_prefix() {
        let dev = parse_monotonic_release_version("release-2026.12.0-dev.20261217.1")
            .expect("canonical prerelease ID");
        assert_eq!(dev.major, 2026);
        assert_eq!(dev.minor, 12);
        assert_eq!(dev.patch, 0);
        assert_eq!(dev.pre.as_str(), "dev.20261217.1");

        let calver = parse_monotonic_release_version("release-2026.03.0")
            .expect("canonical CalVer ID with zero-padded month");
        assert_eq!(calver, semver::Version::new(2026, 3, 0));
    }

    #[test]
    fn parse_monotonic_release_version_preserves_ordering_across_prefix_forms() {
        let prefixed_calver = parse_monotonic_release_version("release-2026.03.0").expect("v1");
        let bare_calver = parse_monotonic_release_version("2026.03.0").expect("v1 bare");
        assert_eq!(prefixed_calver, bare_calver);

        let dev_1 =
            parse_monotonic_release_version("release-2026.12.0-dev.20261217.1").expect("dev 1");
        let dev_2 = parse_monotonic_release_version("2026.12.0-dev.20261217.2").expect("dev 2");
        let final_rel = parse_monotonic_release_version("release-2026.12.0").expect("final");
        let bare_next = parse_monotonic_release_version("2026.12.1").expect("next patch");

        assert!(prefixed_calver < dev_1);
        assert!(dev_1 < dev_2);
        assert!(dev_2 < final_rel);
        assert!(final_rel < bare_next);
    }

    #[test]
    fn parse_monotonic_release_version_rejects_invalid_prefixed_values() {
        for invalid in [
            "",
            "release-",
            "release-notaversion",
            "release-release-2026.03.0",
            "release-2026.03",
            "release-2026.03.0.1",
        ] {
            assert!(
                parse_monotonic_release_version(invalid).is_err(),
                "expected '{invalid}' to be rejected"
            );
        }
    }

    #[tokio::test]
    async fn channel_floor_advance_accepts_canonical_release_ids_and_blocks_rollback() {
        let db = Database::open_in_memory().await.expect("in-memory db");
        let registry_id = db
            .register_registry("canonical-floor", &[], false)
            .await
            .expect("register registry");

        let first = db
            .channel_floor_advance_statements(
                registry_id,
                "dev",
                "release-2026.12.0-dev.20261217.1",
            )
            .await
            .expect("first canonical floor advance");
        db.backend
            .checked_batch(&first)
            .await
            .expect("apply first floor");

        let second = db
            .channel_floor_advance_statements(
                registry_id,
                "dev",
                "release-2026.12.0-dev.20261217.2",
            )
            .await
            .expect("forward canonical floor advance");
        db.backend
            .checked_batch(&second)
            .await
            .expect("apply second floor");

        assert!(
            db.channel_floor_advance_statements(
                registry_id,
                "dev",
                "release-2026.12.0-dev.20261217.1",
            )
            .await
            .is_err(),
            "rollback to older canonical release ID must fail"
        );
    }
}
