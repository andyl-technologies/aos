//! Trust-store and committed `keys.toml` roster subcommands for `apr`.

use clap::Subcommand;

/// Registry trust-store operations.
#[derive(Subcommand)]
pub enum TrustCommand {
    /// Pin a trusted registry signing key in trusted-keys.d
    Pin {
        /// Registry name
        registry: String,
        /// Public key to pin, in <registry>:Ed25519:<base64> form
        #[arg(value_name = "PUBLIC_KEY")]
        key: String,
        /// Replace existing pinned keys for this registry before pinning
        #[arg(long)]
        replace: bool,
    },
    /// List pinned trusted keys
    List {
        /// Registry name to inspect
        registry: Option<String>,
    },
    /// Remove pinned trusted keys for a registry
    #[command(alias = "unpin")]
    Remove {
        /// Registry name
        registry: String,
    },
}

/// Committed registry keys.toml roster operations.
#[derive(Subcommand)]
pub enum KeysCommand {
    /// List active and revoked keys in committed keys.toml
    List {
        /// Registry to operate on
        #[arg(long)]
        registry: Option<String>,
    },
    /// Generate a maintainer Ed25519 keypair and register its private key
    Generate {
        /// Stable key id (also names the private key file)
        #[arg(value_name = "PUBLIC_KEY_ID")]
        id: String,
        /// Also append the public key to committed keys.toml
        #[arg(long)]
        add: bool,
        /// Skip creating a git commit (with --add)
        #[arg(long)]
        no_commit: bool,
        /// Private key path used to sign the roster commit (with --add)
        #[arg(long = "key")]
        signing_key: Option<String>,
        /// Active key id whose configured private key signs the roster
        /// commit (with --add)
        #[arg(long = "key-id")]
        signing_key_id: Option<String>,
        /// Registry to operate on
        #[arg(long)]
        registry: Option<String>,
    },
    /// Register an externally-held maintainer key (from a path or command)
    /// without generating or persisting any key material
    Register {
        /// Stable key id inside keys.toml
        #[arg(value_name = "PUBLIC_KEY_ID")]
        id: String,
        /// Path to the existing private key file
        #[arg(long = "key", value_name = "PATH", conflicts_with = "key_command")]
        key: Option<String>,
        /// Command, run via `sh -c`, that prints the private key to stdout
        #[arg(long = "key-command", value_name = "COMMAND", conflicts_with = "key")]
        key_command: Option<String>,
        /// Registry to operate on
        #[arg(long)]
        registry: Option<String>,
    },
    /// Add an active signing key to committed keys.toml
    Add {
        /// Stable key id for the new public key inside keys.toml
        #[arg(value_name = "PUBLIC_KEY_ID")]
        id: String,
        /// Public key to enroll, in <registry>:Ed25519:<base64> form
        #[arg(value_name = "PUBLIC_KEY")]
        key: String,
        /// Skip creating a git commit
        #[arg(long)]
        no_commit: bool,
        /// Private key path used to sign the roster commit
        #[arg(long = "key")]
        signing_key: Option<String>,
        /// Active key id whose configured private key signs the roster commit
        #[arg(long = "key-id")]
        signing_key_id: Option<String>,
        /// Registry to operate on
        #[arg(long)]
        registry: Option<String>,
    },
    /// Retire an active signing key by moving its id to [[revoked]]
    Retire {
        /// Active key id to retire
        #[arg(value_name = "PUBLIC_KEY_ID")]
        id: String,
        /// Human-readable retirement reason
        #[arg(long)]
        reason: Option<String>,
        /// Active survivor key id expected to vouch for this retirement
        #[arg(long = "vouched-by")]
        vouched_by: Option<String>,
        /// Skip creating a git commit
        #[arg(long)]
        no_commit: bool,
        /// Private key path used to sign the roster commit
        /// (defaults to the vouching key's configured private key)
        #[arg(long = "key")]
        signing_key: Option<String>,
        /// Active key id whose configured private key signs the roster commit
        #[arg(long = "key-id")]
        signing_key_id: Option<String>,
        /// Skip re-signing affected channel and release tags; print them
        /// for manual handling instead
        #[arg(long = "no-resign")]
        no_resign: bool,
        /// Registry to operate on
        #[arg(long)]
        registry: Option<String>,
    },
}
