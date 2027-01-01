//! Canonical package documentation and typed option subcommands for `apm`.

use std::path::PathBuf;

use clap::{Subcommand, ValueEnum};

/// Canonical package-documentation operations.
#[derive(Subcommand)]
pub enum DocumentationCommand {
    /// Search installed documentation or a Hub index
    Search {
        /// Terms to search for; omit to browse documented packages
        #[arg(default_value = "")]
        query: String,
        /// Restrict results to package, option, or operation
        #[arg(long)]
        kind: Option<String>,
        /// Maximum number of results
        #[arg(long, default_value = "25")]
        limit: usize,
        /// Hub root URL for a remote search
        #[arg(long)]
        hub: Option<String>,
        /// Hub registry slug for a remote search
        #[arg(long, requires = "hub")]
        registry: Option<String>,
        /// Hub access token for private registries (used only with --hub)
        #[arg(long, env = "AOS_TOKEN", hide_env_values = true)]
        token: Option<String>,
        /// Search the system package profile instead of the user profile
        #[arg(long)]
        system: bool,
    },
    /// Render one exact package document
    Show {
        /// Package name
        package: String,
        /// Exact version for a remote selection
        #[arg(long)]
        version: Option<String>,
        /// Exact platform for a remote selection
        #[arg(long)]
        platform: Option<String>,
        /// Plain text, canonical JSON, standalone HTML, or roff
        #[arg(long, value_enum)]
        format: Option<DocumentationOutput>,
        /// Write rendered bytes to this file instead of stdout
        #[arg(long)]
        output: Option<PathBuf>,
        /// Hub root URL for a remote lookup
        #[arg(long)]
        hub: Option<String>,
        /// Hub registry slug for a remote lookup
        #[arg(long, requires = "hub")]
        registry: Option<String>,
        /// Hub access token for private registries (used only with --hub)
        #[arg(long, env = "AOS_TOKEN", hide_env_values = true)]
        token: Option<String>,
        /// Read the system package profile instead of the user profile
        #[arg(long)]
        system: bool,
    },
    /// Print the generated package metadata JSON Schema
    Schema {
        /// Fetch the schema from this Hub instead of using the checked local schema
        #[arg(long)]
        hub: Option<String>,
        /// Hub access token (used only with --hub)
        #[arg(long, env = "AOS_TOKEN", hide_env_values = true)]
        token: Option<String>,
    },
    /// Render or install an offline package manpage
    Man {
        /// Installed package name
        package: String,
        /// Install the generated manpage into APM's profile-scoped cache
        #[arg(long)]
        install: bool,
        /// Print only the installed cache path
        #[arg(long, requires = "install")]
        print_path: bool,
        /// Use the system package profile and cache
        #[arg(long)]
        system: bool,
    },
    /// Serve completion, hover, diagnostics, and schema over LSP stdio
    Lsp {
        /// Read the system package profile instead of the user profile
        #[arg(long)]
        system: bool,
        /// Add a canonical documentation JSON file outside the installed profile
        #[arg(long = "document")]
        documents: Vec<PathBuf>,
    },
    /// Serve the installed documentation browser on a loopback HTTP listener
    Serve {
        /// Listener address; non-loopback addresses are rejected
        #[arg(long, default_value = "127.0.0.1:0")]
        listen: String,
        /// Exit after serving one request (useful for automation)
        #[arg(long, hide = true)]
        once: bool,
        /// Read the system package profile instead of the user profile
        #[arg(long)]
        system: bool,
    },
    /// Explain or collect the profile-scoped generated documentation cache
    Cache {
        /// Cache operation to run
        #[command(subcommand)]
        command: DocumentationCacheCommand,
    },
}

/// Typed option discovery and comparison operations.
#[derive(Subcommand)]
pub enum OptionsCommand {
    /// Search option paths and descriptions
    Search {
        /// Terms to search for
        query: String,
        /// Maximum number of results
        #[arg(long, default_value = "25")]
        limit: usize,
        /// Hub root URL for a remote search
        #[arg(long)]
        hub: Option<String>,
        /// Hub registry slug for a remote search
        #[arg(long, requires = "hub")]
        registry: Option<String>,
        /// Hub access token (used only with --hub)
        #[arg(long, env = "AOS_TOKEN", hide_env_values = true)]
        token: Option<String>,
        /// Search the system profile
        #[arg(long)]
        system: bool,
    },
    /// Show one exact option path
    Show {
        /// Exact display path, including `<wildcard>` segments
        path: String,
        /// Restrict the lookup to this package
        #[arg(long)]
        package: Option<String>,
        /// Hub root URL for a remote lookup
        #[arg(long)]
        hub: Option<String>,
        /// Hub registry slug for a remote lookup
        #[arg(long, requires = "hub")]
        registry: Option<String>,
        /// Hub access token (used only with --hub)
        #[arg(long, env = "AOS_TOKEN", hide_env_values = true)]
        token: Option<String>,
        /// Search the system profile
        #[arg(long)]
        system: bool,
    },
    /// Compare option semantics between two exact package versions
    Compare {
        /// Package name
        package: String,
        /// Source version
        #[arg(long)]
        from: String,
        /// Destination version
        #[arg(long)]
        to: String,
        /// Exact platform
        #[arg(long)]
        platform: String,
        /// Hub root URL
        #[arg(long)]
        hub: String,
        /// Hub registry slug
        #[arg(long)]
        registry: String,
        /// Hub access token
        #[arg(long, env = "AOS_TOKEN", hide_env_values = true)]
        token: Option<String>,
    },
    /// Emit exact option paths for shell and editor completion
    Complete {
        /// Path prefix
        prefix: String,
        /// Search the system profile
        #[arg(long)]
        system: bool,
    },
}

/// Generated documentation cache operations.
#[derive(Subcommand)]
pub enum DocumentationCacheCommand {
    /// Report retained documentation and generated manpage cache entries
    Status {
        /// Inspect the system profile cache
        #[arg(long)]
        system: bool,
    },
    /// Remove generated cache entries not serving as canonical package roots
    Gc {
        /// Collect the system profile cache
        #[arg(long)]
        system: bool,
    },
}

/// Supported package-document renderers.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum DocumentationOutput {
    /// Human-readable terminal reference
    Plain,
    /// Exact canonical JSON
    Json,
    /// Standalone safe HTML
    Html,
    /// Troff/groff manpage source
    Man,
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::sync::Mutex;

    use clap::{CommandFactory as _, Parser};

    use crate::cli::{DocumentationCommand, OptionsCommand, PackageCommand};

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    #[derive(Parser)]
    struct TestApmCli {
        #[command(subcommand)]
        command: PackageCommand,
    }

    struct EnvVarGuard {
        key: &'static str,
        previous: Option<std::ffi::OsString>,
    }

    impl EnvVarGuard {
        fn set(key: &'static str, value: &str) -> Self {
            let previous = std::env::var_os(key);
            // SAFETY: serialized across tests in this module via `ENV_LOCK`;
            // no other test in `aos-package-manager` reads or mutates `AOS_TOKEN`.
            unsafe {
                std::env::set_var(key, value);
            }
            Self { key, previous }
        }
    }

    impl Drop for EnvVarGuard {
        fn drop(&mut self) {
            // SAFETY: paired with `EnvVarGuard::set` under `ENV_LOCK`.
            unsafe {
                match self.previous.take() {
                    Some(value) => std::env::set_var(self.key, value),
                    None => std::env::remove_var(self.key),
                }
            }
        }
    }

    #[test]
    fn ambient_aos_token_does_not_break_offline_docs_options_or_schema() {
        let _lock = ENV_LOCK.lock().expect("env lock");
        let _guard = EnvVarGuard::set("AOS_TOKEN", "ambient-secret-token");

        let docs_search = TestApmCli::try_parse_from(["apm", "docs", "search", "nginx"])
            .expect("offline `apm docs search` must parse with AOS_TOKEN set");
        assert!(matches!(
            docs_search.command,
            PackageCommand::Docs {
                command: DocumentationCommand::Search {
                    hub: None,
                    token: Some(_),
                    ..
                }
            }
        ));

        let docs_show = TestApmCli::try_parse_from(["apm", "docs", "show", "nginx"])
            .expect("offline `apm docs show` must parse with AOS_TOKEN set");
        assert!(matches!(
            docs_show.command,
            PackageCommand::Docs {
                command: DocumentationCommand::Show {
                    hub: None,
                    token: Some(_),
                    ..
                }
            }
        ));

        let docs_schema = TestApmCli::try_parse_from(["apm", "docs", "schema"])
            .expect("offline `apm docs schema` must parse with AOS_TOKEN set");
        assert!(matches!(
            docs_schema.command,
            PackageCommand::Docs {
                command: DocumentationCommand::Schema {
                    hub: None,
                    token: Some(_),
                }
            }
        ));

        let options_search = TestApmCli::try_parse_from(["apm", "options", "search", "port"])
            .expect("offline `apm options search` must parse with AOS_TOKEN set");
        assert!(matches!(
            options_search.command,
            PackageCommand::Options {
                command: OptionsCommand::Search {
                    hub: None,
                    token: Some(_),
                    ..
                }
            }
        ));

        let options_show = TestApmCli::try_parse_from(["apm", "options", "show", "services.port"])
            .expect("offline `apm options show` must parse with AOS_TOKEN set");
        assert!(matches!(
            options_show.command,
            PackageCommand::Options {
                command: OptionsCommand::Show {
                    hub: None,
                    token: Some(_),
                    ..
                }
            }
        ));

        let schema = TestApmCli::try_parse_from(["apm", "schema", "nginx"])
            .expect("offline `apm schema` must parse with AOS_TOKEN set");
        assert!(matches!(
            schema.command,
            PackageCommand::Schema {
                hub: None,
                token: Some(_),
                ..
            }
        ));

        // Verify `--token` still reads `AOS_TOKEN` and does not require `--hub`.
        let cmd = TestApmCli::command();
        let schema_cmd = cmd
            .find_subcommand("schema")
            .expect("schema subcommand exists");
        let token_arg = schema_cmd
            .get_arguments()
            .find(|arg| arg.get_id() == "token")
            .expect("token arg exists");
        assert_eq!(token_arg.get_env(), Some(OsStr::new("AOS_TOKEN")));
    }
}
