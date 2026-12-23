//! Channels helpers in the releases capability.

use super::*;

/// Parses a release version for monotonic channel-floor comparisons.
///
/// Accepts standard SemVer (`1.2.3`, `2026.10.0-rc.1`), canonical `aos-`
/// release identifiers (`aos-2026.9.0-rc.1`), and CalVer-style dotted numeric
/// triples with zero-padded month or patch components such as `2026.03.0`,
/// normalizing leading zeros on numeric core components so monotonic ordering
/// matches SemVer precedence.
///
/// # Errors
///
/// Returns an error if `value` cannot be parsed as a valid version.
pub(in crate::db) fn parse_monotonic_release_version(value: &str) -> Result<semver::Version> {
    let candidate = value.strip_prefix("aos-").unwrap_or(value);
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
