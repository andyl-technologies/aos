//! Authenticated, incomplete object requirements derived from retained SQL.
//!
//! Generation-twelve coverage explicitly classifies every source column. Exact
//! scalar references and identity/version fields are projected only into the
//! encrypted private stream. Secret cells are excluded; opaque application and
//! mutation cells contribute context-bound digests and unresolved dependencies.
//! This is a requirements list, never physical existence, graph closure,
//! journal settlement, provider permission, import or activation authority.
//!
//! ```text
//! authenticated capture -> private constraint replay -> encrypted requirements
//! requirements + exact source capture -> replay and exact projection comparison
//! ```

use std::collections::BTreeMap;
use std::sync::LazyLock;

use anyhow::{Result, ensure};
use serde::Serialize;
use sha2::{Digest, Sha256};
#[cfg(test)]
use zeroize::Zeroizing;

use crate::snapshot::GENERATION27_RETIRED_COLUMNS;
use crate::snapshot::SnapshotClassifier;
use crate::snapshot::SnapshotSchemaManifest;
use crate::snapshot::generation_contract_document;
use crate::snapshot::retire_columns;
use crate::value::Row;
use crate::value::Value;

mod codec;
mod io;

pub use codec::{ObjectRequirementsOutput, ObjectRequirementsReader, ObjectRequirementsWriter};

#[cfg(test)]
mod tests;

const GENERATION8_COMPACT_COVERAGE: &str = include_str!("coverage-v8.tsv");

static GENERATION8_COVERAGE: LazyLock<Result<String, String>> = LazyLock::new(|| {
    let source = generation_contract_document(8).map_err(|err| err.to_string())?;
    expand_compact_coverage(GENERATION8_COMPACT_COVERAGE, source).map_err(|err| err.to_string())
});
static GENERATION12_COVERAGE: LazyLock<Result<String, String>> = LazyLock::new(|| {
    let base = GENERATION8_COVERAGE.as_ref().map_err(Clone::clone)?;
    Ok(super::merge_sorted_table_contract(
        "# Generation-twelve requirements coverage; immutable generation-eight coverage remains separate.\n# table\tcolumn\tfamily\tpolicy",
        base.as_str(),
        include_str!("coverage-v12-delta.tsv"),
    ))
});
static GENERATION13_COVERAGE: LazyLock<Result<String, String>> = LazyLock::new(|| {
    let base = GENERATION12_COVERAGE.as_ref().map_err(Clone::clone)?;
    Ok([base.as_str(), include_str!("coverage-v13-delta.tsv")].concat())
});
static GENERATION16_COVERAGE: LazyLock<Result<String, String>> = LazyLock::new(|| {
    let base = GENERATION13_COVERAGE.as_ref().map_err(Clone::clone)?;
    Ok([base.as_str(), include_str!("coverage-v16-delta.tsv")].concat())
});
static GENERATION25_COVERAGE: LazyLock<Result<String, String>> = LazyLock::new(|| {
    let base = GENERATION16_COVERAGE.as_ref().map_err(Clone::clone)?;
    Ok([base.as_str(), include_str!("coverage-v25-delta.tsv")].concat())
});
static GENERATION27_COVERAGE: LazyLock<Result<String, String>> = LazyLock::new(|| {
    let base = GENERATION25_COVERAGE.as_ref().map_err(Clone::clone)?;
    Ok([
        retire_columns(base.as_str(), 1, GENERATION27_RETIRED_COLUMNS).as_str(),
        include_str!("coverage-v27-delta.tsv"),
    ]
    .concat())
});
static GENERATION28_COVERAGE: LazyLock<Result<String, String>> = LazyLock::new(|| {
    let base = GENERATION27_COVERAGE.as_ref().map_err(Clone::clone)?;
    Ok([base.as_str(), include_str!("coverage-v28-delta.tsv")].concat())
});
static GENERATION29_COVERAGE: LazyLock<Result<String, String>> = LazyLock::new(|| {
    let base = GENERATION28_COVERAGE.as_ref().map_err(Clone::clone)?;
    Ok([base.as_str(), include_str!("coverage-v29-delta.tsv")].concat())
});
static GENERATION30_COVERAGE: LazyLock<Result<String, String>> = LazyLock::new(|| {
    let base = GENERATION29_COVERAGE.as_ref().map_err(Clone::clone)?;
    Ok([base.as_str(), include_str!("coverage-v30-delta.tsv")].concat())
});
static GENERATION31_COVERAGE: LazyLock<Result<String, String>> = LazyLock::new(|| {
    let base = GENERATION30_COVERAGE.as_ref().map_err(Clone::clone)?;
    Ok([base.as_str(), include_str!("coverage-v31-delta.tsv")].concat())
});
static GENERATION32_COVERAGE: LazyLock<Result<String, String>> = LazyLock::new(|| {
    let base = GENERATION31_COVERAGE.as_ref().map_err(Clone::clone)?;
    Ok([base.as_str(), include_str!("coverage-v32-delta.tsv")].concat())
});
static GENERATION33_COVERAGE: LazyLock<Result<String, String>> = LazyLock::new(|| {
    let base = GENERATION32_COVERAGE.as_ref().map_err(Clone::clone)?;
    Ok([base.as_str(), include_str!("coverage-v33-delta.tsv")].concat())
});
static GENERATION34_COVERAGE: LazyLock<Result<String, String>> = LazyLock::new(|| {
    let base = GENERATION33_COVERAGE.as_ref().map_err(Clone::clone)?;
    Ok([base.as_str(), include_str!("coverage-v34-delta.tsv")].concat())
});
static COVERAGE: LazyLock<Result<String, String>> = LazyLock::new(|| {
    let base = GENERATION34_COVERAGE.as_ref().map_err(Clone::clone)?;
    Ok([base.as_str(), include_str!("coverage-v35-delta.tsv")].concat())
});

/// Expands a compact coverage contract (`table\t*\tfamily\tdefault_policy` plus
/// explicit per-column override rows) into the canonical 4-column per-column
/// TSV aligned with `source`.
///
/// Fails closed if any table lacks a default rule, any table or column rule is
/// duplicated, an override disagrees with its table family, or any default or
/// override names a table or column absent from `source`.
fn expand_compact_coverage(compact: &str, source: &str) -> Result<String> {
    let mut defaults: BTreeMap<&str, (&str, &str)> = BTreeMap::new();
    let mut overrides: BTreeMap<(&str, &str), (&str, &str)> = BTreeMap::new();

    for line in compact
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
    {
        let fields: Vec<_> = line.split('\t').collect();
        ensure!(
            fields.len() == 4,
            "compact object coverage row is malformed"
        );
        if fields[1] == "*" {
            ensure!(
                defaults.insert(fields[0], (fields[2], fields[3])).is_none(),
                "compact object coverage table default is duplicated"
            );
        } else {
            ensure!(
                overrides
                    .insert((fields[0], fields[1]), (fields[2], fields[3]))
                    .is_none(),
                "compact object coverage column override is duplicated"
            );
        }
    }

    for (&(table, _), &(family, _)) in &overrides {
        let (default_family, _) = defaults.get(table).ok_or_else(|| {
            anyhow::anyhow!("compact object coverage override lacks table default")
        })?;
        ensure!(
            family == *default_family,
            "compact object coverage override family differs from table default"
        );
    }

    let mut seen_tables = std::collections::BTreeSet::new();
    let mut seen_overrides = std::collections::BTreeSet::new();
    let mut expanded = String::new();

    for line in source
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
    {
        let fields: Vec<_> = line.split('\t').collect();
        ensure!(fields.len() == 7, "object coverage source row is malformed");
        let table = fields[0];
        let column = fields[2];
        seen_tables.insert(table);
        let (family, policy) = if let Some(&entry) = overrides.get(&(table, column)) {
            seen_overrides.insert((table, column));
            entry
        } else {
            *defaults
                .get(table)
                .ok_or_else(|| anyhow::anyhow!("object coverage table default is missing"))?
        };
        expanded.push_str(table);
        expanded.push('\t');
        expanded.push_str(column);
        expanded.push('\t');
        expanded.push_str(family);
        expanded.push('\t');
        expanded.push_str(policy);
        expanded.push('\n');
    }

    ensure!(
        seen_tables.len() == defaults.len() && seen_overrides.len() == overrides.len(),
        "compact object coverage contains unknown table or column"
    );

    Ok(expanded)
}

fn coverage_document(slot: &'static LazyLock<Result<String, String>>) -> Result<&'static str> {
    slot.as_deref().map_err(|err| anyhow::anyhow!("{err}"))
}
const PROFILE: &str = "aos.hub.object-requirements/v1";
const RECORD_BYTES: usize = 1024 * 1024;
const FAMILIES: [&str; 10] = [
    "none",
    "catalogue_copy",
    "authority_dependency",
    "mutation_dependency",
    "cache_store_root",
    "oci_root",
    "registry_store_root",
    "image_root",
    "operation_dependency",
    "application_dependency",
];

/// Hard bounds for projected records, independent of source and frame limits.
#[derive(Debug, Clone, Copy)]
pub struct ObjectRequirementsLimits {
    /// Maximum projected source rows, at most ten million.
    pub max_rows: u64,
}

impl Default for ObjectRequirementsLimits {
    fn default() -> Self {
        Self {
            max_rows: 1_000_000,
        }
    }
}

impl ObjectRequirementsLimits {
    fn validate(self) -> Result<()> {
        ensure!(
            (1..=10_000_000).contains(&self.max_rows),
            "object requirements limits are invalid"
        );
        Ok(())
    }
}

/// Value-free counts from exact source projection, without completeness claims.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ObjectRequirementsCounts {
    /// Rows that carry an object, authority, operation or application dependency.
    pub projected_rows: u64,
    /// Every retained source row consumed in exact authenticated ordinal order.
    pub source_retained_rows: u64,
    /// Non-null opaque cells requiring separate typed application closure.
    pub opaque_dependencies: u64,
    /// Non-null source secret cells deliberately absent from requirements.
    pub excluded_secret_cells: u64,
    /// Projected row counts by the fixed compiled family names.
    pub families: BTreeMap<String, u64>,
}

#[derive(Clone, Copy)]
enum Policy {
    Omit,
    Value,
    DependencyDigest,
    SecretExcluded,
}

struct Column {
    name: String,
    policy: Policy,
}

struct Table {
    family: String,
    columns: Vec<Column>,
}

/// Exact current-schema coverage with bounded, one-row private projection.
///
/// Construction proves compiled coverage only. Authentication and relational
/// validation of source rows are caller obligations before publishing a result.
pub struct ObjectRequirementsCoverage {
    tables: BTreeMap<String, Table>,
    schema: SnapshotSchemaManifest,
    coverage_sha256: String,
}

impl ObjectRequirementsCoverage {
    /// Admits the complete literal generation-eight column coverage contract.
    ///
    /// # Errors
    ///
    /// Rejects changed, missing, duplicate or reordered source/coverage columns,
    /// unknown policies/families or inconsistent policies for secret originals.
    pub fn current8() -> Result<Self> {
        Self::from_generation_contract(
            coverage_document(&GENERATION8_COVERAGE)?,
            generation_contract_document(8)?,
            8,
        )
    }

    /// Admits immutable generation-twelve requirements coverage.
    ///
    /// # Errors
    /// Refuses missing, reordered or changed columns and incompatible privacy policies.
    pub fn current12() -> Result<Self> {
        Self::from_generation_contract(
            coverage_document(&GENERATION12_COVERAGE)?,
            generation_contract_document(12)?,
            12,
        )
    }

    /// Admits immutable generation-thirteen requirements coverage.
    ///
    /// # Errors
    /// Refuses missing, reordered or changed columns and incompatible privacy policies.
    pub fn current13() -> Result<Self> {
        Self::from_generation_contract(
            coverage_document(&GENERATION13_COVERAGE)?,
            generation_contract_document(13)?,
            13,
        )
    }

    /// Admits the current Native documentation and deployment requirements.
    ///
    /// # Errors
    /// Refuses changed columns or inconsistent confidentiality policies.
    pub fn current16() -> Result<Self> {
        Self::from_generation_contract(
            coverage_document(&GENERATION16_COVERAGE)?,
            generation_contract_document(16)?,
            16,
        )
    }

    /// Admits the current identity, controller, documentation and deployment coverage.
    ///
    /// # Errors
    /// Refuses changed columns or inconsistent confidentiality policies.
    pub fn current25() -> Result<Self> {
        Self::from_generation_contract(
            coverage_document(&GENERATION25_COVERAGE)?,
            generation_contract_document(25)?,
            25,
        )
    }

    /// Admits the generation-twenty-seven coverage, including retired binding ids.
    ///
    /// # Errors
    /// Refuses changed columns or inconsistent confidentiality policies.
    pub fn current27() -> Result<Self> {
        Self::from_generation_contract(
            coverage_document(&GENERATION27_COVERAGE)?,
            generation_contract_document(27)?,
            27,
        )
    }

    /// Admits the generation-twenty-eight coverage, including inline Visibility pointer originals.
    ///
    /// # Errors
    /// Refuses changed columns or inconsistent confidentiality policies.
    pub fn current28() -> Result<Self> {
        Self::from_generation_contract(
            coverage_document(&GENERATION28_COVERAGE)?,
            generation_contract_document(28)?,
            28,
        )
    }

    /// Admits the generation-twenty-nine coverage, including normalized package assessment tables.
    ///
    /// # Errors
    /// Refuses changed columns or inconsistent confidentiality policies.
    pub fn current29() -> Result<Self> {
        Self::from_generation_contract(
            coverage_document(&GENERATION29_COVERAGE)?,
            generation_contract_document(29)?,
            29,
        )
    }

    /// Admits the generation-thirty coverage, including passkey
    /// incarnation/deletion tracking and terminal plan expiry.
    ///
    /// # Errors
    /// Refuses changed columns or inconsistent confidentiality policies.
    pub fn current30() -> Result<Self> {
        Self::from_generation_contract(
            coverage_document(&GENERATION30_COVERAGE)?,
            generation_contract_document(30)?,
            30,
        )
    }

    /// Admits the generation-thirty-one coverage, including cache GC
    /// durable leases, receipt settlement, per-location quota charges, leak
    /// ledger, and cache multipart upload rows.
    ///
    /// # Errors
    /// Refuses changed columns or inconsistent confidentiality policies.
    pub fn current31() -> Result<Self> {
        Self::from_generation_contract(
            coverage_document(&GENERATION31_COVERAGE)?,
            generation_contract_document(31)?,
            31,
        )
    }

    /// Admits the generation-thirty-two coverage, including direct-upload
    /// promotion tracking and durable reaper claim leases.
    ///
    /// # Errors
    /// Refuses changed columns or inconsistent confidentiality policies.
    pub fn current32() -> Result<Self> {
        Self::from_generation_contract(
            coverage_document(&GENERATION32_COVERAGE)?,
            generation_contract_document(32)?,
            32,
        )
    }

    /// Admits the generation-thirty-three coverage, including durable
    /// post-publish registry index job tracking.
    ///
    /// # Errors
    /// Refuses changed columns or inconsistent confidentiality policies.
    pub fn current33() -> Result<Self> {
        Self::from_generation_contract(
            coverage_document(&GENERATION33_COVERAGE)?,
            generation_contract_document(33)?,
            33,
        )
    }

    /// Admits the generation-thirty-four coverage, including direct
    /// single-surface `testing`-tier `production/edge` release publications.
    ///
    /// # Errors
    /// Refuses changed columns or inconsistent confidentiality policies.
    pub fn current34() -> Result<Self> {
        Self::from_generation_contract(
            coverage_document(&GENERATION34_COVERAGE)?,
            generation_contract_document(34)?,
            34,
        )
    }

    /// Admits the current generation-thirty-five coverage, including
    /// publication activity tracking and pointer restore backup records.
    ///
    /// # Errors
    /// Refuses changed columns or inconsistent confidentiality policies.
    pub fn current35() -> Result<Self> {
        Self::from_contract(coverage_document(&COVERAGE)?)
    }

    fn from_contract(coverage: &str) -> Result<Self> {
        Self::from_generation_contract(coverage, generation_contract_document(35)?, 35)
    }

    fn from_generation_contract(coverage: &str, source: &str, generation: usize) -> Result<Self> {
        let source = source
            .lines()
            .filter(|line| !line.is_empty() && !line.starts_with('#'));
        let mut contract = coverage
            .lines()
            .filter(|line| !line.is_empty() && !line.starts_with('#'));
        let mut tables: BTreeMap<String, Table> = BTreeMap::new();
        for line in source {
            let original: Vec<_> = line.split('\t').collect();
            let fields: Vec<_> = contract
                .next()
                .ok_or_else(|| anyhow::anyhow!("object coverage is incomplete"))?
                .split('\t')
                .collect();
            ensure!(
                original.len() == 7
                    && fields.len() == 4
                    && fields[0] == original[0]
                    && fields[1] == original[2],
                "object coverage differs from source"
            );
            ensure!(
                FAMILIES.contains(&fields[2]),
                "object coverage family is unknown"
            );
            let policy = match fields[3] {
                "omit" => Policy::Omit,
                "value" => Policy::Value,
                "dependency_digest" => Policy::DependencyDigest,
                "secret_excluded" => Policy::SecretExcluded,
                _ => anyhow::bail!("object coverage policy is unknown"),
            };
            ensure!(
                (original[6] == "secret") == matches!(policy, Policy::SecretExcluded)
                    && (!matches!(policy, Policy::Value)
                        || !matches!(
                            original[6],
                            "private_json" | "private_cell" | "secret" | "oci_inventory_progress"
                        ))
                    && (original[1] == "retain" || fields[2] == "none"),
                "object coverage confidentiality policy differs"
            );
            let table = tables.entry(fields[0].into()).or_insert_with(|| Table {
                family: fields[2].into(),
                columns: Vec::new(),
            });
            ensure!(
                table.family == fields[2]
                    && !table.columns.iter().any(|column| column.name == fields[1]),
                "object coverage table differs"
            );
            table.columns.push(Column {
                name: fields[1].into(),
                policy,
            });
        }
        ensure!(
            contract.next().is_none(),
            "object coverage has extra columns"
        );
        let classifier = SnapshotClassifier::for_supported_generation(generation)?;
        Ok(Self {
            tables,
            schema: classifier.manifest().clone(),
            coverage_sha256: hex::encode(Sha256::digest(coverage.as_bytes())),
        })
    }

    /// Compares an authenticated source manifest with this exact current contract.
    ///
    /// Historical capture verification stays supported separately; this first
    /// requirements projection never silently upgrades a historical schema.
    ///
    /// # Errors
    ///
    /// Rejects any generation, identity, migration or classification difference.
    pub fn require_schema(&self, schema: &SnapshotSchemaManifest) -> Result<()> {
        ensure!(
            schema == &self.schema,
            "object requirements source schema differs"
        );
        Ok(())
    }

    fn header(&self, archive: &str, role: &str, source_root_sha256: &str) -> Header {
        Header {
            kind: "header",
            profile: PROFILE,
            archive_id: archive.into(),
            role: role.into(),
            source_capture_root_sha256: source_root_sha256.into(),
            schema: self.schema.clone(),
            coverage_sha256: self.coverage_sha256.clone(),
            pending: [
                "signed_graph_closure",
                "physical_content_and_incarnations",
                "external_journal_continuity",
                "source_credential_and_key_custody",
                "old_writer_fencing",
                "target_import_and_activation",
            ],
        }
    }

    fn project(
        &self,
        name: &str,
        sequence: u64,
        row: &Row,
        counts: &mut ObjectRequirementsCounts,
        limits: ObjectRequirementsLimits,
    ) -> Result<Option<Projection>> {
        ensure!(
            counts.source_retained_rows < 10_000_000,
            "object requirements source rows exceed limits"
        );
        ensure!(
            sequence == counts.source_retained_rows,
            "object requirements source order differs"
        );
        add(&mut counts.source_retained_rows)?;
        let table = self
            .tables
            .get(name)
            .ok_or_else(|| anyhow::anyhow!("object requirements table is unknown"))?;
        ensure!(
            row.len() == table.columns.len(),
            "object requirements source row shape differs"
        );
        let mut estimate = 1024usize;
        for (index, column) in table.columns.iter().enumerate() {
            let value = row
                .value(index)
                .ok_or_else(|| anyhow::anyhow!("object requirements source cell is absent"))?;
            if matches!(column.policy, Policy::SecretExcluded) && !value.is_null() {
                add(&mut counts.excluded_secret_cells)?;
            }
            if table.family != "none" && matches!(column.policy, Policy::Value) {
                let length = match value {
                    Value::Text(text) => text.len(),
                    Value::Bytes(bytes) => bytes.len(),
                    _ => 16,
                };
                estimate = estimate
                    .checked_add(
                        length
                            .checked_mul(6)
                            .ok_or_else(|| anyhow::anyhow!("object requirement exceeds limits"))?
                            + column.name.len()
                            + 128,
                    )
                    .ok_or_else(|| anyhow::anyhow!("object requirement exceeds limits"))?;
            } else if matches!(column.policy, Policy::DependencyDigest) {
                estimate = estimate.saturating_add(column.name.len() + 256);
            }
        }
        ensure!(
            estimate <= RECORD_BYTES,
            "object requirement exceeds record limits"
        );
        if table.family == "none" {
            return Ok(None);
        }
        ensure!(
            counts.projected_rows < limits.max_rows,
            "object requirements exceed row limits"
        );
        let mut cells = Vec::with_capacity(table.columns.len());
        for (index, column) in table.columns.iter().enumerate() {
            let value = row
                .value(index)
                .ok_or_else(|| anyhow::anyhow!("object requirements source cell is absent"))?;
            let value = match column.policy {
                Policy::Omit | Policy::SecretExcluded => continue,
                Policy::Value => scalar(value)?,
                Policy::DependencyDigest if value.is_null() => CellValue::Null,
                Policy::DependencyDigest => {
                    add(&mut counts.opaque_dependencies)?;
                    CellValue::UnresolvedDigest {
                        sha256: dependency_digest(name, &column.name, value)?,
                    }
                }
            };
            cells.push(Cell {
                column: column.name.clone(),
                value,
            });
        }
        add(&mut counts.projected_rows)?;
        add(counts.families.entry(table.family.clone()).or_default())?;
        Ok(Some(Projection {
            kind: "requirement",
            source_row: sequence.to_string(),
            source_table: name.into(),
            family: table.family.clone(),
            cells,
        }))
    }
}

fn add(value: &mut u64) -> Result<()> {
    *value = value
        .checked_add(1)
        .ok_or_else(|| anyhow::anyhow!("object requirements counter exceeds limits"))?;
    Ok(())
}

#[derive(Serialize)]
struct Header {
    kind: &'static str,
    profile: &'static str,
    archive_id: String,
    role: String,
    source_capture_root_sha256: String,
    schema: SnapshotSchemaManifest,
    coverage_sha256: String,
    pending: [&'static str; 6],
}

#[derive(Serialize)]
struct Projection {
    kind: &'static str,
    source_row: String,
    source_table: String,
    family: String,
    cells: Vec<Cell>,
}

#[derive(Serialize)]
struct Cell {
    column: String,
    value: CellValue,
}

#[derive(Serialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
enum CellValue {
    Integer(String),
    Text(String),
    BytesHex(String),
    Null,
    UnresolvedDigest { sha256: String },
}

fn scalar(value: &Value) -> Result<CellValue> {
    Ok(match value {
        Value::Int(value) => CellValue::Integer(value.to_string()),
        Value::Text(value) => CellValue::Text(value.clone()),
        Value::Bytes(value) => CellValue::BytesHex(hex::encode(value)),
        Value::Null => CellValue::Null,
        Value::Real(_) => anyhow::bail!("object requirement scalar is unsupported"),
    })
}

fn dependency_digest(table: &str, column: &str, value: &Value) -> Result<String> {
    let mut hash = Sha256::new();
    hash.update(b"aos.hub.object-requirement-private-dependency/v1\0");
    for identity in [table, column] {
        hash.update((identity.len() as u64).to_be_bytes());
        hash.update(identity.as_bytes());
    }
    match value {
        Value::Text(text) => {
            hash.update(b"text\0");
            hash.update(text.as_bytes());
        }
        Value::Bytes(bytes) => {
            hash.update(b"bytes\0");
            hash.update(bytes);
        }
        Value::Int(value) => {
            hash.update(b"integer\0");
            hash.update(value.to_be_bytes());
        }
        _ => anyhow::bail!("object requirement dependency is unsupported"),
    }
    Ok(hex::encode(hash.finalize()))
}

fn hash_string(value: &str) -> Result<()> {
    ensure!(
        value.len() == 64
            && value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        "object requirements source digest is invalid"
    );
    Ok(())
}

#[cfg(test)]
fn bytes(value: &impl Serialize) -> Result<Zeroizing<Vec<u8>>> {
    io::encode(value)
}
