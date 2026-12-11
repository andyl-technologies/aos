//! Package recipe migration options (`aos maintain migrate ...`).

/// Minimum risk floor for recipe migration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "clap", derive(clap::ValueEnum))]
pub enum MaintainMigrateRisk {
    /// Low-risk package
    Low,
    /// Standard-risk package
    Normal,
    /// High-risk package
    High,
    /// Security-critical package
    Critical,
}

/// Options for migrating legacy package recipes.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct MaintainMigrateArgs {
    /// Package attribute names or repository-relative `.nix` recipe paths
    #[cfg_attr(feature = "clap", arg(required = true, value_name = "TARGET"))]
    pub targets: Vec<String>,
    /// Write migrated recipe files atomically after verifying syntax round-trip
    #[cfg_attr(feature = "clap", arg(long, conflicts_with = "check"))]
    pub write: bool,
    /// Fail non-zero unless every target already uses `mkUpstream` or `mkGithubUpstream`
    #[cfg_attr(feature = "clap", arg(long, conflicts_with = "write"))]
    pub check: bool,
    /// Minimum risk floor written to the generated contract
    #[cfg_attr(feature = "clap", arg(long, value_enum, value_name = "RISK"))]
    pub risk: Option<MaintainMigrateRisk>,
    /// Explicit major or major.minor series line (for example `1` or `1.24`)
    #[cfg_attr(feature = "clap", arg(long, value_name = "SERIES"))]
    pub series: Option<String>,
    /// Explicit Repology advisory project name
    #[cfg_attr(feature = "clap", arg(long, value_name = "PROJECT"))]
    pub repology: Option<String>,
}
