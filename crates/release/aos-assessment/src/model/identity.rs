//! Security identity, component security metadata, and subject declarations.
//!
//! Defines the declarative identity model (`CPE`, `Ecosystem`, `PURL`, `Git`,
//! `Unmapped`) attached to package components, along with canonical sorting and
//! field validation rules matching `pkgs/build-support/_upstream.nix`.

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

use super::{AdvisoryProvider, VersionScheme, validate_bounded_text};

/// CPE part classifier restricted to application, OS, or hardware entries.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub enum CpePart {
    /// Application (`a`).
    #[serde(rename = "a")]
    Application,
    /// Operating system (`o`).
    #[serde(rename = "o")]
    OperatingSystem,
    /// Hardware (`h`).
    #[serde(rename = "h")]
    Hardware,
}

impl CpePart {
    /// Returns the single-letter CPE 2.3 part code.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Application => "a",
            Self::OperatingSystem => "o",
            Self::Hardware => "h",
        }
    }
}

/// Declarative security identity attaching a package component to advisory feeds.
#[derive(Clone, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum SecurityIdentity {
    /// Structured CPE 2.3 product identity without wildcards.
    #[serde(rename_all = "camelCase")]
    Cpe {
        /// CPE part (`a`, `o`, or `h`).
        part: CpePart,
        /// Vendor identifier.
        vendor: String,
        /// Product identifier.
        product: String,
        /// Optional edition qualifier.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        edition: Option<String>,
        /// Optional target software qualifier.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_software: Option<String>,
        /// Optional target hardware qualifier.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_hardware: Option<String>,
    },
    /// Ecosystem-qualified package coordinate (for example `crates.io` or `Go`).
    #[serde(rename_all = "camelCase")]
    Ecosystem {
        /// Advisory ecosystem name.
        ecosystem: String,
        /// Package name within the ecosystem.
        name: String,
    },
    /// Package URL coordinate (`pkg:<type>/...`).
    #[serde(rename_all = "camelCase")]
    Purl {
        /// Canonical Package URL string.
        value: String,
    },
    /// Pinned upstream Git repository and full commit hash.
    #[serde(rename_all = "camelCase")]
    Git {
        /// Credential-free HTTPS repository URL.
        repository: String,
        /// 40- or 64-character lowercase hexadecimal commit hash.
        commit: String,
    },
    /// Explicit declaration that no upstream advisory mapping exists.
    #[serde(rename_all = "camelCase")]
    Unmapped {
        /// Bounded machine-readable reason code.
        reason: String,
        /// Human explanation of why the component is unmapped.
        explanation: String,
    },
}

impl SecurityIdentity {
    /// Returns a canonical sort key matching `pkgs/build-support/_upstream.nix`.
    #[must_use]
    pub fn sort_key(&self) -> Vec<&str> {
        match self {
            Self::Cpe {
                part,
                vendor,
                product,
                edition,
                target_software,
                target_hardware,
            } => vec![
                "cpe",
                part.as_str(),
                vendor.as_str(),
                product.as_str(),
                edition.as_deref().unwrap_or(""),
                target_software.as_deref().unwrap_or(""),
                target_hardware.as_deref().unwrap_or(""),
            ],
            Self::Ecosystem { ecosystem, name } => {
                vec!["ecosystem", ecosystem.as_str(), name.as_str()]
            }
            Self::Git { repository, commit } => {
                vec!["git", repository.as_str(), commit.as_str()]
            }
            Self::Purl { value } => vec!["purl", value.as_str()],
            Self::Unmapped {
                reason,
                explanation,
            } => vec!["unmapped", reason.as_str(), explanation.as_str()],
        }
    }

    /// Formats a CPE 2.3 URI prefix (`cpe:2.3:<part>:<vendor>:<product>`) when applicable.
    #[must_use]
    pub fn cpe_prefix(&self) -> Option<String> {
        match self {
            Self::Cpe {
                part,
                vendor,
                product,
                ..
            } => Some(format!("cpe:2.3:{}:{vendor}:{product}", part.as_str())),
            _ => None,
        }
    }

    /// Validates field bounds, URL safety, and CPE/PURL/Git syntax.
    ///
    /// # Errors
    ///
    /// Returns an error if any field violates syntax, length, or character limits.
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Cpe {
                vendor,
                product,
                edition,
                target_software,
                target_hardware,
                ..
            } => {
                validate_cpe_field("vendor", vendor)?;
                validate_cpe_field("product", product)?;
                if let Some(value) = edition {
                    validate_cpe_field("edition", value)?;
                }
                if let Some(value) = target_software {
                    validate_cpe_field("targetSoftware", value)?;
                }
                if let Some(value) = target_hardware {
                    validate_cpe_field("targetHardware", value)?;
                }
            }
            Self::Ecosystem { ecosystem, name } => {
                validate_bounded_text("security ecosystem", ecosystem, 128)?;
                validate_bounded_text("security ecosystem package name", name, 512)?;
            }
            Self::Purl { value } => {
                validate_bounded_text("security PURL", value, 2048)?;
                let Some(rest) = value.strip_prefix("pkg:") else {
                    bail!("security PURL must start with pkg:");
                };
                let Some((purl_type, path)) = rest.split_once('/') else {
                    bail!("security PURL must contain pkg:<type>/<name>");
                };
                if purl_type.is_empty()
                    || path.is_empty()
                    || !purl_type.bytes().enumerate().all(|(idx, byte)| {
                        if idx == 0 {
                            byte.is_ascii_lowercase()
                        } else {
                            byte.is_ascii_lowercase()
                                || byte.is_ascii_digit()
                                || matches!(byte, b'.' | b'+' | b'-')
                        }
                    })
                {
                    bail!("security PURL has invalid type or path: {value}");
                }
            }
            Self::Git { repository, commit } => {
                validate_bounded_text("security Git repository", repository, 2048)?;
                let parsed = url::Url::parse(repository)
                    .map_err(|err| anyhow::anyhow!("invalid security Git repository URL: {err}"))?;
                if parsed.scheme() != "https"
                    || !parsed.username().is_empty()
                    || parsed.password().is_some()
                    || parsed.query().is_some()
                    || parsed.fragment().is_some()
                {
                    bail!("security Git repository must be a credential-free HTTPS URL");
                }
                if !matches!(commit.len(), 40 | 64)
                    || !commit
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
                {
                    bail!("security Git commit must be 40 or 64 lowercase hex characters");
                }
            }
            Self::Unmapped {
                reason,
                explanation,
            } => {
                validate_bounded_text("unmapped reason", reason, 128)?;
                validate_bounded_text("unmapped explanation", explanation, 2048)?;
            }
        }
        Ok(())
    }
}

impl Ord for SecurityIdentity {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.sort_key().cmp(&other.sort_key())
    }
}

impl PartialOrd for SecurityIdentity {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Package-authored declaration of how completely its dependencies are represented.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DependencyCoverageState {
    /// All vendored and runtime subcomponents are declared.
    Complete,
    /// Only top-level or partial subcomponents are declared.
    Partial,
    /// Dependency inventory completeness has not been established.
    Unknown,
}

/// Declared dependency coverage and rationale carried on a package component.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct DependencyCoverage {
    /// Declared coverage level.
    pub state: DependencyCoverageState,
    /// Human explanation for the declared state.
    pub basis: String,
}

impl DependencyCoverage {
    /// Validates the rationale text.
    ///
    /// # Errors
    ///
    /// Returns an error if `basis` is empty, oversized, or contains control characters.
    pub fn validate(&self) -> Result<()> {
        validate_bounded_text("dependencyCoverage.basis", &self.basis, 2048)
    }
}

/// Optional security metadata attached to a package component in `mkUpstream`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ComponentSecurity {
    /// Strictly sorted, unique security identities (1..=32).
    pub identities: Vec<SecurityIdentity>,
    /// Optional sorted advisory provider preferences.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub advisory_sources: Vec<AdvisoryProvider>,
    /// Optional package-authored dependency coverage declaration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dependency_coverage: Option<DependencyCoverage>,
}

impl ComponentSecurity {
    /// Validates cardinality, ordering, uniqueness, and inner fields.
    ///
    /// # Errors
    ///
    /// Returns an error if identities are empty, unsorted, duplicated, or malformed.
    pub fn validate(&self) -> Result<()> {
        if self.identities.is_empty() || self.identities.len() > 32 {
            bail!("component security.identities must contain 1..=32 entries");
        }
        let mut previous: Option<&SecurityIdentity> = None;
        for identity in &self.identities {
            identity.validate()?;
            if previous.is_some_and(|prior| prior >= identity) {
                bail!("component security.identities must be strictly sorted and unique");
            }
            previous = Some(identity);
        }
        if self.advisory_sources.len() > 8 {
            bail!("component security.advisorySources exceeds 8 entries");
        }
        let mut prev_source: Option<AdvisoryProvider> = None;
        for source in &self.advisory_sources {
            if prev_source.is_some_and(|prior| prior.as_str() >= source.as_str()) {
                bail!("component security.advisorySources must be strictly sorted and unique");
            }
            prev_source = Some(*source);
        }
        if let Some(coverage) = &self.dependency_coverage {
            coverage.validate()?;
        }
        Ok(())
    }
}

/// One package component included in an assessment subject.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ComponentDeclaration {
    /// Component name within the subject (for example `main`).
    pub name: String,
    /// Current installed or packaged version string.
    pub current_version: String,
    /// Version scheme used to compare upstream candidates.
    pub version_scheme: VersionScheme,
    /// Optional major series constraint (`latest-in-series`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub series_major: Option<u64>,
    /// Optional minor series constraint (requires `series_major`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub series_minor: Option<u64>,
    /// Whether prerelease candidates are eligible updates.
    #[serde(default)]
    pub allow_prerelease: bool,
    /// Minimum release age in days before a candidate is eligible.
    #[serde(default)]
    pub minimum_age_days: u64,
    /// Optional upstream discovery repository or feed descriptor (for example `github:owner/repo`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_source: Option<String>,
    /// Optional security identities and advisory source preferences.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security: Option<ComponentSecurity>,
}

/// One assessable package or update-unit subject.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SubjectDeclaration {
    /// Stable subject identifier (for example `unit:zlib-1` or `pkg:zlib@1.3.2`).
    pub subject_ref: String,
    /// Package or family display coordinate (for example `zlib`).
    pub package_name: String,
    /// Current packaged version.
    pub current_version: String,
    /// Declared components belonging to this subject.
    pub components: Vec<ComponentDeclaration>,
}

fn validate_cpe_field(label: &str, value: &str) -> Result<()> {
    validate_bounded_text(&format!("security CPE {label}"), value, 256)?;
    if value == "-"
        || value
            .bytes()
            .any(|byte| matches!(byte, b'*' | b'?' | b':' | b'\\'))
    {
        bail!("security CPE {label} cannot contain wildcards or escape characters");
    }
    Ok(())
}
