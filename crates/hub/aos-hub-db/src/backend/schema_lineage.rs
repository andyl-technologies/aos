//! Serving schema lineage admission for fresh initialization, forward upgrades,
//! and bounded rolling-upgrade serving windows.
//!
//! A serving database is admitted when it is empty (fresh initialization) or
//! bears an identity within [`SCHEMA_LINEAGE`] — either the bare lineage prefix
//! (`"aos-hub/canonical-serving"`) or a backward-compatible version-suffixed
//! identity (`"aos-hub/canonical-serving/<N>"`) — with a schema version inside
//! the configured [`ServingVersionWindow`]. Databases in lineage with
//! `version < MIGRATIONS.len()` are upgraded forward inside the driver's
//! migration transaction/lock. Incompatible identities, uninitialized
//! non-empty schemas, out-of-window versions, and unsupported downgrades fail
//! closed before any schema writes.

use crate::db::{MIGRATIONS, MIN_SERVING_SCHEMA_VERSION, SCHEMA_LINEAGE};
use anyhow::{Result, ensure};

/// Bounds SQLite metadata read before serving initialization.
pub const MAX_SCHEMA_OBJECTS: usize = 4096;
/// Bounds total SQLite metadata bytes.
pub const MAX_SCHEMA_BYTES: usize = 16 * 1024 * 1024;
/// Bounds one SQLite SQL definition.
pub const MAX_SCHEMA_DEFINITION_BYTES: usize = 128 * 1024;
/// Bounds one SQLite identifier.
pub const MAX_SCHEMA_IDENTIFIER_BYTES: usize = 255;
/// Bounds one `hub_schema_identity.identity` value read before validation.
pub const MAX_SCHEMA_IDENTITY_BYTES: usize = 128;

/// Explains the required explicit reset without claiming a catalogue attestation.
pub const RESET_REQUIRED: &str = "This nonempty Hub schema cannot serve under the current schema identity. Preserve the source database and recovery evidence, then explicitly initialize a new canonical database or use a separately reviewed manual import. Initialization refused before schema bookkeeping writes.";

/// Environment variable optionally raising `max_compatible_version` above
/// `MIGRATIONS.len()` during rolling upgrades against an ahead-migrated DB.
pub const MAX_COMPATIBLE_SCHEMA_VERSION_ENV: &str = "HUB_MAX_COMPATIBLE_SCHEMA_VERSION";

/// `instance_config` key persisting the database's monotonic minimum serving
/// generation (`LIFE-1`, `LIFE-2`).
pub const MINIMUM_SERVING_GENERATION_CONFIG_KEY: &str = "minimum_serving_generation";

/// `instance_config` key persisting the MySQL forward-migration per-statement
/// ledger while an individual non-transactional migration script is executing
/// (`LIFE-5`, `LIFE-23`).
pub const MYSQL_MIGRATION_STATEMENT_LEDGER_CONFIG_KEY: &str = "mysql_migration_statement_ledger";

/// One completed statement entry recorded in [`MysqlMigrationStatementLedger`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MysqlLedgerStatementRecord {
    /// Zero-based index of the statement within the migration script.
    pub index: usize,
    /// Lowercase 64-hex SHA-256 digest of the statement text.
    pub sha256: String,
}

/// Durable per-statement forward-migration ledger stored in `instance_config`
/// for MySQL-family engines whose DDL statements commit implicitly (`LIFE-23`).
///
/// ```text
/// {
///   "script_index": 31,
///   "script_sha256": "<64 lowercase hex>",
///   "completed_statements": [
///     { "index": 0, "sha256": "<64 lowercase hex>" }
///   ]
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MysqlMigrationStatementLedger {
    /// Zero-based index into `MIGRATIONS` for the script currently in progress.
    pub script_index: usize,
    /// Lowercase 64-hex SHA-256 digest of the full script text.
    pub script_sha256: String,
    /// Statements already committed for `script_index`, ordered by `index`.
    pub completed_statements: Vec<MysqlLedgerStatementRecord>,
}

impl MysqlMigrationStatementLedger {
    /// Creates an empty ledger marking `script_index` as started.
    #[must_use]
    pub fn new(script_index: usize, script_sha256: String) -> Self {
        Self {
            script_index,
            script_sha256,
            completed_statements: Vec::new(),
        }
    }

    /// Validates ledger digest syntax and strict statement-index ordering.
    ///
    /// # Errors
    ///
    /// Returns an error if any SHA-256 digest is malformed or if statement
    /// indices are duplicated or unsorted.
    pub fn validate(&self) -> Result<()> {
        ensure!(
            is_lowercase_sha256(&self.script_sha256),
            "mysql migration ledger script_sha256 is malformed"
        );
        let mut previous: Option<usize> = None;
        for entry in &self.completed_statements {
            ensure!(
                is_lowercase_sha256(&entry.sha256),
                "mysql migration ledger statement digest is malformed"
            );
            if let Some(prev) = previous {
                ensure!(
                    entry.index > prev,
                    "mysql migration ledger completed_statements must be strictly ascending"
                );
            }
            previous = Some(entry.index);
        }
        Ok(())
    }

    /// Returns the recorded SHA-256 digest for statement `index`, if already
    /// marked completed.
    #[must_use]
    pub fn completed_digest(&self, index: usize) -> Option<&str> {
        self.completed_statements
            .iter()
            .find(|entry| entry.index == index)
            .map(|entry| entry.sha256.as_str())
    }

    /// Records statement `index` with `sha256` in ascending index order.
    ///
    /// # Errors
    ///
    /// Returns an error if `sha256` is malformed or if `index` was already
    /// recorded with a different digest.
    pub fn record_completed(&mut self, index: usize, sha256: String) -> Result<()> {
        ensure!(
            is_lowercase_sha256(&sha256),
            "mysql migration statement digest is malformed"
        );
        if let Some(existing) = self.completed_digest(index) {
            ensure!(
                existing == sha256,
                "mysql migration ledger digest mismatch for statement {index}"
            );
            return Ok(());
        }
        self.completed_statements
            .push(MysqlLedgerStatementRecord { index, sha256 });
        self.completed_statements.sort_by_key(|entry| entry.index);
        Ok(())
    }
}

fn is_lowercase_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Parses a persisted `minimum_serving_generation` string (`>= 1`, canonical
/// decimal without leading zeros).
///
/// # Errors
///
/// Returns an error if `raw` is empty, has leading zeros, is non-numeric, or
/// parses to `0`.
pub fn parse_minimum_serving_generation(raw: &str) -> Result<usize> {
    let value = raw
        .parse::<usize>()
        .map_err(|_| anyhow::anyhow!("invalid {MINIMUM_SERVING_GENERATION_CONFIG_KEY} '{raw}'"))?;
    ensure!(
        value >= 1 && value.to_string() == raw,
        "invalid {MINIMUM_SERVING_GENERATION_CONFIG_KEY} '{raw}'"
    );
    Ok(value)
}

/// Bounds the schema versions admitted within [`SCHEMA_LINEAGE`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServingVersionWindow {
    /// Lowest schema version eligible for serving or forward migration.
    pub min_serving_version: usize,
    /// Target compiled migration version (`MIGRATIONS.len()`).
    pub target_version: usize,
    /// Highest additive future schema version tolerated for rolling-upgrade
    /// serving without re-running migrations (`>= target_version`).
    pub max_compatible_version: usize,
}

impl ServingVersionWindow {
    /// Returns the default strict window for this compiled binary:
    /// `[MIN_SERVING_SCHEMA_VERSION, MIGRATIONS.len()]` with no future
    /// rolling-upgrade allowance.
    #[must_use]
    pub const fn current() -> Self {
        Self {
            min_serving_version: MIN_SERVING_SCHEMA_VERSION,
            target_version: MIGRATIONS.len(),
            max_compatible_version: MIGRATIONS.len(),
        }
    }

    /// Constructs a rolling-upgrade window targeting `target_version` while
    /// tolerating databases already migrated up to `max_compatible_version`.
    ///
    /// # Errors
    /// Returns an error if `target_version < MIN_SERVING_SCHEMA_VERSION` or
    /// `max_compatible_version < target_version`.
    pub fn with_forward_compat(
        target_version: usize,
        max_compatible_version: usize,
    ) -> Result<Self> {
        Self::new(
            MIN_SERVING_SCHEMA_VERSION,
            target_version,
            max_compatible_version,
        )
    }

    /// Parses an optional `max_compatible_version` string into a serving window
    /// targeting `MIGRATIONS.len()`.
    ///
    /// When `raw` is `None` or empty, returns [`Self::current`].
    ///
    /// # Errors
    /// Returns an error if `raw` is not a valid positive integer or is less
    /// than `MIGRATIONS.len()`.
    pub fn from_max_compatible_str(raw: Option<&str>) -> Result<Self> {
        let Some(trimmed) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
            return Ok(Self::current());
        };
        let max_compatible = trimmed.parse::<usize>().map_err(|_| {
            anyhow::anyhow!(
                "{MAX_COMPATIBLE_SCHEMA_VERSION_ENV} must be a positive integer, got '{trimmed}'"
            )
        })?;
        Self::with_forward_compat(MIGRATIONS.len(), max_compatible)
    }

    /// Resolves the runtime serving window from
    /// [`MAX_COMPATIBLE_SCHEMA_VERSION_ENV`], defaulting to [`Self::current`].
    ///
    /// # Errors
    /// Returns an error if [`MAX_COMPATIBLE_SCHEMA_VERSION_ENV`] is set to an
    /// invalid value or a version below `MIGRATIONS.len()`.
    pub fn from_env() -> Result<Self> {
        match std::env::var(MAX_COMPATIBLE_SCHEMA_VERSION_ENV) {
            Ok(value) => Self::from_max_compatible_str(Some(&value)),
            Err(std::env::VarError::NotPresent) => Ok(Self::current()),
            Err(std::env::VarError::NotUnicode(_)) => {
                anyhow::bail!("{MAX_COMPATIBLE_SCHEMA_VERSION_ENV} must be valid UTF-8")
            }
        }
    }

    /// Returns whether an applied schema version is settled for serving under
    /// this window (`target_version <= applied <= max_compatible_version`).
    #[must_use]
    pub const fn admits_settled(&self, applied: usize) -> bool {
        applied >= self.target_version && applied <= self.max_compatible_version
    }

    /// Returns whether an applied schema version and optional persisted
    /// `minimum_serving_generation` floor are settled for serving under this
    /// binary's window (`LIFE-1`, `LIFE-2`).
    ///
    /// A binary is admitted only when its compiled `target_version` meets the
    /// database's `minimum_serving_generation` floor (and the floor itself does
    /// not exceed `applied`).
    #[must_use]
    pub const fn admits_settled_with_floor(
        &self,
        applied: usize,
        minimum_serving_generation: Option<usize>,
    ) -> bool {
        if !self.admits_settled(applied) {
            return false;
        }
        match minimum_serving_generation {
            Some(floor) => floor >= 1 && floor <= applied && self.target_version >= floor,
            None => true,
        }
    }

    /// Constructs an explicit serving version window for rolling upgrades or
    /// minimum-version enforcement.
    ///
    /// # Errors
    /// Returns an error if `min_serving_version == 0`,
    /// `min_serving_version > target_version`, or
    /// `target_version > max_compatible_version`.
    pub fn new(
        min_serving_version: usize,
        target_version: usize,
        max_compatible_version: usize,
    ) -> Result<Self> {
        ensure!(
            min_serving_version >= 1
                && min_serving_version <= target_version
                && target_version <= max_compatible_version,
            "invalid serving version window"
        );
        Ok(Self {
            min_serving_version,
            target_version,
            max_compatible_version,
        })
    }
}

/// Parses an identity belonging to [`SCHEMA_LINEAGE`].
///
/// Accepts either:
/// - the version-independent lineage prefix (`"aos-hub/canonical-serving"`,
///   returning `Some(None)`), or
/// - a backward-compatible version-suffixed identity
///   (`"aos-hub/canonical-serving/<N>"` where `<N>` is a canonical positive
///   decimal integer without leading zeros, returning `Some(Some(N))`).
///
/// Returns `None` for any historical, foreign, or malformed identity.
#[must_use]
pub fn parse_serving_lineage_identity(identity: &str) -> Option<Option<usize>> {
    if identity == SCHEMA_LINEAGE {
        return Some(None);
    }
    let suffix = identity.strip_prefix(SCHEMA_LINEAGE)?.strip_prefix('/')?;
    if suffix.is_empty()
        || suffix.starts_with('0')
        || !suffix.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    let embedded = suffix.parse::<usize>().ok()?;
    (embedded >= 1).then_some(Some(embedded))
}

/// Returns whether `identity` belongs to [`SCHEMA_LINEAGE`] and any embedded
/// version does not exceed `max_compatible_version`.
#[must_use]
pub fn is_compatible_serving_identity(identity: &str, max_compatible_version: usize) -> bool {
    match parse_serving_lineage_identity(identity) {
        Some(None) => true,
        Some(Some(embedded)) => embedded <= max_compatible_version,
        None => false,
    }
}

/// One SQLite metadata row read under the held initialization lock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqliteSchemaObject {
    /// SQLite object type.
    pub kind: String,
    /// Object name.
    pub name: String,
    /// Parent table name.
    pub table: String,
    /// Persisted SQL, absent for implicit indexes.
    pub definition: Option<String>,
}

/// Selects the current native or Worker migration singleton.
#[derive(Debug, Clone, Copy)]
pub enum SqliteMigrationLedger {
    /// Native version singleton.
    Native,
    /// Worker singleton with id zero.
    Worker,
}

/// Admitted serving initialization states.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaAdmission {
    /// Zero for an empty schema; `min_serving_version..=max_compatible_version`
    /// for an existing database within [`SCHEMA_LINEAGE`].
    pub applied: usize,
}

impl SchemaAdmission {
    /// Returns whether this admitted database requires forward migration to
    /// reach `target_version`.
    #[must_use]
    pub const fn needs_migration(&self, target_version: usize) -> bool {
        self.applied < target_version
    }
}

/// Admits empty initialization, exact-version reopen, or forward upgrade under
/// [`SCHEMA_LINEAGE`] using [`ServingVersionWindow::current`].
///
/// The caller holds the same connection's migration lock and reads these rows
/// only after detecting the actual metadata tables. Databases bearing a
/// different lineage (such as historical baselines), missing/duplicate markers,
/// version zero, or a version ahead of [`MIGRATIONS`] (downgrade) fail closed.
///
/// # Errors
/// Returns explicit reset/import guidance for any incompatible or downgraded state.
pub fn admit_serving(empty: bool, version: &[i64], identity: &[String]) -> Result<SchemaAdmission> {
    admit_serving_window(empty, version, identity, ServingVersionWindow::current())
}

/// Admits empty initialization, forward upgrade, or rolling-upgrade serving
/// within an explicit [`ServingVersionWindow`].
///
/// # Errors
/// Returns explicit reset/import guidance for unknown/foreign lineages,
/// malformed markers, or versions outside `[min_serving_version, max_compatible_version]`.
pub fn admit_serving_window(
    empty: bool,
    version: &[i64],
    identity: &[String],
    window: ServingVersionWindow,
) -> Result<SchemaAdmission> {
    admit_serving_window_with_floor(empty, version, identity, None, window)
}

/// Admits empty initialization, forward upgrade, or rolling-upgrade serving
/// within an explicit [`ServingVersionWindow`] while also validating any
/// persisted `minimum_serving_generation` floor (`LIFE-1`, `LIFE-2`).
///
/// # Errors
/// Returns explicit reset/import guidance for unknown/foreign lineages,
/// malformed markers, versions outside `[min_serving_version, max_compatible_version]`,
/// or binaries whose `target_version` falls below `minimum_serving_generation`.
pub fn admit_serving_window_with_floor(
    empty: bool,
    version: &[i64],
    identity: &[String],
    minimum_serving_generation: Option<usize>,
    window: ServingVersionWindow,
) -> Result<SchemaAdmission> {
    ensure!(
        window.min_serving_version >= 1
            && window.min_serving_version <= window.target_version
            && window.target_version <= window.max_compatible_version,
        "{RESET_REQUIRED}"
    );
    if empty {
        ensure!(
            version.is_empty() && identity.is_empty() && minimum_serving_generation.is_none(),
            "{RESET_REQUIRED}"
        );
        return Ok(SchemaAdmission { applied: 0 });
    }
    ensure!(
        version.len() == 1
            && identity.len() == 1
            && is_compatible_serving_identity(&identity[0], window.max_compatible_version),
        "{RESET_REQUIRED}"
    );
    let current = usize::try_from(version[0]).map_err(|_| anyhow::anyhow!(RESET_REQUIRED))?;
    ensure!(
        (window.min_serving_version..=window.max_compatible_version).contains(&current),
        "{RESET_REQUIRED}"
    );
    if let Some(floor) = minimum_serving_generation {
        ensure!(
            floor >= 1 && floor <= current && window.target_version >= floor,
            "{RESET_REQUIRED}"
        );
    }
    Ok(SchemaAdmission { applied: current })
}

/// Applies the reset-only admission rule to bounded SQLite metadata using
/// [`ServingVersionWindow::current`].
///
/// # Errors
/// Returns reset/import guidance for metadata overflow or invalid singletons.
pub fn admit_sqlite(
    objects: &[SqliteSchemaObject],
    ledger: SqliteMigrationLedger,
    version: &[i64],
    singleton_id: &[i64],
    identity: &[String],
) -> Result<SchemaAdmission> {
    admit_sqlite_window(
        objects,
        ledger,
        version,
        singleton_id,
        identity,
        ServingVersionWindow::current(),
    )
}

/// Applies the reset-only admission rule to bounded SQLite metadata within an
/// explicit [`ServingVersionWindow`].
///
/// # Errors
/// Returns reset/import guidance for metadata overflow, invalid singletons, or
/// schema versions outside `window`.
pub fn admit_sqlite_window(
    objects: &[SqliteSchemaObject],
    ledger: SqliteMigrationLedger,
    version: &[i64],
    singleton_id: &[i64],
    identity: &[String],
    window: ServingVersionWindow,
) -> Result<SchemaAdmission> {
    admit_sqlite_window_with_floor(
        objects,
        ledger,
        version,
        singleton_id,
        identity,
        None,
        window,
    )
}

/// Applies the reset-only admission rule to bounded SQLite metadata within an
/// explicit [`ServingVersionWindow`] and optional persisted
/// `minimum_serving_generation` floor (`LIFE-1`, `LIFE-2`).
///
/// # Errors
/// Returns reset/import guidance for metadata overflow, invalid singletons,
/// schema versions outside `window`, or binaries below `minimum_serving_generation`.
pub fn admit_sqlite_window_with_floor(
    objects: &[SqliteSchemaObject],
    ledger: SqliteMigrationLedger,
    version: &[i64],
    singleton_id: &[i64],
    identity: &[String],
    minimum_serving_generation: Option<usize>,
    window: ServingVersionWindow,
) -> Result<SchemaAdmission> {
    ensure!(objects.len() <= MAX_SCHEMA_OBJECTS, "{RESET_REQUIRED}");
    let mut total = 0usize;
    for object in objects {
        ensure!(
            object.name.len() <= MAX_SCHEMA_IDENTIFIER_BYTES
                && object.table.len() <= MAX_SCHEMA_IDENTIFIER_BYTES
                && object
                    .definition
                    .as_ref()
                    .is_none_or(|sql| sql.len() <= MAX_SCHEMA_DEFINITION_BYTES),
            "{RESET_REQUIRED}"
        );
        total = total
            .checked_add(
                object.kind.len()
                    + object.name.len()
                    + object.table.len()
                    + object.definition.as_ref().map_or(0, String::len),
            )
            .ok_or_else(|| anyhow::anyhow!(RESET_REQUIRED))?;
    }
    ensure!(total <= MAX_SCHEMA_BYTES, "{RESET_REQUIRED}");
    match ledger {
        SqliteMigrationLedger::Native => ensure!(singleton_id.is_empty(), "{RESET_REQUIRED}"),
        SqliteMigrationLedger::Worker => ensure!(
            singleton_id.len() == version.len() && singleton_id.iter().all(|id| *id == 0),
            "{RESET_REQUIRED}"
        ),
    }
    admit_serving_window_with_floor(
        objects.is_empty(),
        version,
        identity,
        minimum_serving_generation,
        window,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{HISTORICAL_SCHEMA_IDENTITY, SCHEMA_IDENTITY};

    #[test]
    fn parses_lineage_prefix_and_legacy_version_suffixed_identities() {
        assert_eq!(parse_serving_lineage_identity(SCHEMA_LINEAGE), Some(None));
        assert_eq!(
            parse_serving_lineage_identity(SCHEMA_IDENTITY),
            Some(Some(MIGRATIONS.len()))
        );
        assert_eq!(
            parse_serving_lineage_identity("aos-hub/canonical-serving/28"),
            Some(Some(28))
        );
        assert_eq!(
            parse_serving_lineage_identity("aos-hub/canonical-serving/8"),
            Some(Some(8))
        );

        for invalid in [
            HISTORICAL_SCHEMA_IDENTITY,
            "foreign",
            "",
            "aos-hub/canonical-serving/",
            "aos-hub/canonical-serving/0",
            "aos-hub/canonical-serving/01",
            "aos-hub/canonical-serving/29/extra",
            "aos-hub/canonical-serving/-1",
        ] {
            assert_eq!(
                parse_serving_lineage_identity(invalid),
                None,
                "must reject {invalid}"
            );
        }
    }

    #[test]
    fn admits_lineage_prefix_legacy_versions_and_rolling_upgrade_window() {
        let target = MIGRATIONS.len();

        // Bare lineage prefix and earlier version-suffixed identities admit for forward upgrade.
        assert_eq!(
            admit_serving(false, &[28], &["aos-hub/canonical-serving".into()]).unwrap(),
            SchemaAdmission { applied: 28 }
        );
        assert_eq!(
            admit_serving(false, &[28], &["aos-hub/canonical-serving/28".into()]).unwrap(),
            SchemaAdmission { applied: 28 }
        );
        assert_eq!(
            admit_serving(
                false,
                &[i64::try_from(target).unwrap()],
                &[SCHEMA_IDENTITY.into()]
            )
            .unwrap(),
            SchemaAdmission { applied: target }
        );

        // Default strict window still rejects future versions and historical lineages.
        assert!(
            admit_serving(
                false,
                &[i64::try_from(target + 1).unwrap()],
                &[SCHEMA_LINEAGE.into()],
            )
            .is_err()
        );
        assert!(
            admit_serving(
                false,
                &[i64::try_from(target).unwrap()],
                &[HISTORICAL_SCHEMA_IDENTITY.into()],
            )
            .is_err()
        );

        // Rolling-upgrade window admits compatible additive future version without migration,
        // while still rejecting below min_serving_version or above max_compatible_version.
        let rolling = ServingVersionWindow::new(25, target, target + 1).unwrap();
        let ahead = admit_serving_window(
            false,
            &[i64::try_from(target + 1).unwrap()],
            &[SCHEMA_LINEAGE.into()],
            rolling,
        )
        .unwrap();
        assert_eq!(ahead.applied, target + 1);
        assert!(!ahead.needs_migration(target));

        let behind = admit_serving_window(
            false,
            &[25],
            &["aos-hub/canonical-serving/25".into()],
            rolling,
        )
        .unwrap();
        assert_eq!(behind.applied, 25);
        assert!(behind.needs_migration(target));

        assert!(
            admit_serving_window(
                false,
                &[24],
                &["aos-hub/canonical-serving/24".into()],
                rolling,
            )
            .is_err()
        );
        assert!(
            admit_serving_window(
                false,
                &[i64::try_from(target + 2).unwrap()],
                &[SCHEMA_LINEAGE.into()],
                rolling,
            )
            .is_err()
        );
        assert!(
            admit_serving_window(
                false,
                &[i64::try_from(target).unwrap()],
                &[format!("{SCHEMA_LINEAGE}/{}", target + 2)],
                rolling,
            )
            .is_err()
        );
    }

    #[test]
    fn minimum_serving_generation_admits_within_window_and_excludes_older_binaries() {
        let target = MIGRATIONS.len();
        let rolling = ServingVersionWindow::new(8, target, target + 2).unwrap();

        // Older binary (target) serves an expanded schema (target + 1) when
        // minimum_serving_generation <= target.
        let admitted = admit_serving_window_with_floor(
            false,
            &[i64::try_from(target + 1).unwrap()],
            &[SCHEMA_LINEAGE.into()],
            Some(target),
            rolling,
        )
        .unwrap();
        assert_eq!(admitted.applied, target + 1);
        assert!(rolling.admits_settled_with_floor(target + 1, Some(target)));

        // Contracting migration raises minimum_serving_generation past target ->
        // older binary is excluded fail-closed.
        assert!(
            admit_serving_window_with_floor(
                false,
                &[i64::try_from(target + 1).unwrap()],
                &[SCHEMA_LINEAGE.into()],
                Some(target + 1),
                rolling,
            )
            .is_err()
        );
        assert!(!rolling.admits_settled_with_floor(target + 1, Some(target + 1)));

        // Invalid or out-of-range floors fail closed.
        assert!(
            admit_serving_window_with_floor(
                false,
                &[i64::try_from(target).unwrap()],
                &[SCHEMA_LINEAGE.into()],
                Some(0),
                rolling,
            )
            .is_err()
        );
        assert!(
            admit_serving_window_with_floor(
                false,
                &[i64::try_from(target).unwrap()],
                &[SCHEMA_LINEAGE.into()],
                Some(target + 1),
                rolling,
            )
            .is_err()
        );
        assert_eq!(parse_minimum_serving_generation("8").unwrap(), 8);
        assert!(parse_minimum_serving_generation("0").is_err());
        assert!(parse_minimum_serving_generation("08").is_err());
        assert!(parse_minimum_serving_generation("abc").is_err());
    }
}
