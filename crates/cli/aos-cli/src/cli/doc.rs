//! Clap surface and selector validation for `aos doc` / `aos docs`.
//!
//! Documentation sources are explicit subcommands (`repo`, `package`, `hub`,
//! `runtime`) so clap enforces mode-specific options before repository or
//! network access begins.

use std::path::PathBuf;

use anyhow::{Context, Result, ensure};
use aos_package_manager::DocumentationCommand;
use clap::Subcommand;

use super::{AbilityRenderFormat, Commands};

#[derive(Subcommand)]
pub enum DocCmd {
    /// Browse and search Nix repository documentation
    Repo {
        /// Repository path or flake URI (default: current directory)
        source: Option<String>,
        /// Documentation path to look up
        path: Option<String>,
        /// Search all entries
        #[arg(long)]
        search: Option<String>,
        /// List entries under a prefix
        #[arg(long)]
        list: Option<String>,
        /// Force rebuild index
        #[arg(long)]
        rebuild: bool,
    },
    /// Inspect or search installed package documentation
    Package {
        /// Package name to display (mutually exclusive with --search)
        #[arg(conflicts_with = "search")]
        package: Option<String>,
        /// Search installed package documentation
        #[arg(long, conflicts_with_all = ["package", "version", "platform"])]
        search: Option<String>,
        /// Select the system installed-package profile
        #[arg(long)]
        system: bool,
        /// Exact installed package version
        #[arg(long)]
        version: Option<String>,
        /// Exact installed package platform
        #[arg(long)]
        platform: Option<String>,
    },
    /// Search package documentation on an AOS Hub
    Hub {
        /// Search query (mutually exclusive with --search)
        #[arg(conflicts_with = "search")]
        query: Option<String>,
        /// Search query
        #[arg(long, conflicts_with = "query")]
        search: Option<String>,
        /// Hub origin URL (or AOS_HUB env)
        #[arg(long, env = "AOS_HUB")]
        hub: Option<String>,
        /// Organization/registry slug
        #[arg(long)]
        registry: Option<String>,
        /// Hub access token (or AOS_TOKEN env)
        #[arg(long, env = "AOS_TOKEN", hide_env_values = true)]
        token: Option<String>,
    },
    /// Render a native runtime documentation or transaction JSON file
    Runtime {
        /// Native runtime document JSON file
        path: PathBuf,
        /// Output format (text, json, or html)
        #[arg(long, value_enum)]
        format: Option<AbilityRenderFormat>,
        /// Write rendered output to this file instead of stdout
        #[arg(long)]
        output: Option<PathBuf>,
    },
}

impl Commands {
    /// Validates documentation selectors before repository or network access.
    ///
    /// Returns a package-manager command for installed or Hub documentation,
    /// and `None` for repository/native runtime documentation or another command.
    ///
    /// # Errors
    ///
    /// Returns an error for missing selectors or invalid Hub origins and
    /// registry paths.
    #[allow(dead_code)]
    pub(crate) fn documentation_command(&self) -> Result<Option<DocumentationCommand>> {
        let Self::Doc { command } = self else {
            return Ok(None);
        };

        match command.as_ref() {
            DocCmd::Repo { .. } | DocCmd::Runtime { .. } => Ok(None),
            DocCmd::Package {
                package,
                search,
                system,
                version,
                platform,
            } => {
                if let Some(query) = search {
                    ensure!(
                        !query.trim().is_empty(),
                        "documentation search requires a nonempty query"
                    );
                    Ok(Some(DocumentationCommand::Search {
                        query: query.clone(),
                        kind: None,
                        limit: 25,
                        hub: None,
                        registry: None,
                        token: None,
                        system: *system,
                    }))
                } else {
                    let package = package
                        .clone()
                        .context("aos doc package requires a package name or --search QUERY")?;
                    ensure!(
                        !package.trim().is_empty(),
                        "aos doc package requires a package name"
                    );
                    Ok(Some(DocumentationCommand::Show {
                        package,
                        version: version.clone(),
                        platform: platform.clone(),
                        format: None,
                        output: None,
                        hub: None,
                        registry: None,
                        token: None,
                        system: *system,
                    }))
                }
            }
            DocCmd::Hub {
                query,
                search,
                hub,
                registry,
                token,
            } => {
                let origin = hub
                    .clone()
                    .context("aos doc hub requires --hub URL (or AOS_HUB) and --registry SLUG")?;
                validate_hub_origin(&origin)?;

                let registry = registry
                    .clone()
                    .context("aos doc hub requires --registry SLUG")?;
                validate_registry_slug(&registry)?;

                let query = search
                    .clone()
                    .or_else(|| query.clone())
                    .context("aos doc hub requires a search query")?;
                ensure!(
                    !query.trim().is_empty(),
                    "documentation search requires a nonempty query"
                );

                Ok(Some(DocumentationCommand::Search {
                    query,
                    kind: None,
                    limit: 25,
                    hub: Some(origin),
                    registry: Some(registry),
                    token: token.clone(),
                    system: false,
                }))
            }
        }
    }
}

/// Validates that a Hub origin is a bare HTTP(S) origin with no credentials, path, query, or fragment.
#[allow(dead_code)]
fn validate_hub_origin(origin: &str) -> Result<()> {
    let url = url::Url::parse(origin)
        .map_err(|_| anyhow::anyhow!("--hub must be a valid HTTP(S) origin"))?;
    ensure!(
        matches!(url.scheme(), "http" | "https")
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
            && url.path() == "/",
        "--hub must be an HTTP(S) origin without credentials, path, query, or fragment"
    );
    Ok(())
}

/// Validates an organization/registry slug (nested project paths allowed, no traversal segments).
#[allow(dead_code)]
fn validate_registry_slug(registry: &str) -> Result<()> {
    ensure!(
        registry.split('/').count() >= 2
            && registry.split('/').all(|part| {
                !part.is_empty()
                    && part != "."
                    && part != ".."
                    && part.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')
                    })
            }),
        "--registry must be an organization/registry slug (nested project paths are allowed)"
    );
    Ok(())
}
