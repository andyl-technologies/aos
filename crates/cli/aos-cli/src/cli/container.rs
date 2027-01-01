//! Clap surface for `aos container`.
//!
//! The command family deliberately remains distinct from `aos image`, whose
//! established contract is signed AOS disk/system images. Definition commands
//! use Nix; path and registry operations are daemon-free.

use std::path::PathBuf;

use clap::{Args, Subcommand, ValueEnum};

/// Selects the local artifact layout produced by `aos container build` and `pull`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub enum ContainerFormat {
    /// Produce a directory in OCI image-layout format.
    #[default]
    OciLayout,
    /// Produce an uncompressed OCI image-layout tar archive.
    OciArchive,
    /// Produce a Docker-load-compatible tar archive.
    DockerArchive,
}

impl From<ContainerFormat> for aos_oci::ArtifactFormat {
    fn from(value: ContainerFormat) -> Self {
        match value {
            ContainerFormat::OciLayout => Self::OciLayout,
            ContainerFormat::OciArchive => Self::OciArchive,
            ContainerFormat::DockerArchive => Self::DockerArchive,
        }
    }
}

#[derive(Subcommand)]
pub enum ContainerCommand {
    /// List Nix-defined container images
    List,
    /// Show one evaluated container definition
    Show {
        /// Container definition name
        name: String,
    },
    /// Build one Nix-defined container image
    Build {
        /// Container definition name
        name: String,
        /// Select OS/architecture, such as linux/amd64
        #[arg(long)]
        platform: Option<String>,
        /// Select the local artifact representation
        #[arg(long, value_enum, default_value_t)]
        format: ContainerFormat,
        /// Write the result at this path
        #[arg(short = 'o', long)]
        output: Option<PathBuf>,
        /// Remote AOS build server URL
        #[arg(long, env = "AOS_REMOTE")]
        remote: Option<String>,
        /// Remote build view
        #[arg(long, env = "AOS_VIEW", default_value = "default")]
        view: String,
        /// Remote build provisioning token (AOS_BUILD_TOKEN or AOS_TOKEN env)
        #[arg(long, env = "AOS_BUILD_TOKEN", hide_env_values = true)]
        token: Option<String>,
    },
    /// Verify and inspect a definition, local artifact, or registry reference
    Inspect {
        /// Definition name, local path, or AUTHORITY/REPOSITORY reference
        target: String,
        /// Select OS/architecture, such as linux/amd64
        #[arg(long)]
        platform: Option<String>,
        /// Emit the selected layout's exact index JSON
        #[arg(long)]
        raw: bool,
        /// Override the registry HTTP(S) origin
        #[arg(
            long = "registry-origin",
            visible_alias = "hub",
            env = "AOS_REGISTRY_ORIGIN"
        )]
        hub: Option<String>,
        /// Use this registry access token (AOS_OCI_TOKEN, AOS_REGISTRY_TOKEN, or AOS_TOKEN env)
        #[arg(long, env = "AOS_OCI_TOKEN", hide_env_values = true)]
        token: Option<String>,
    },
    /// Pull a registry reference without a container daemon
    Pull {
        /// AUTHORITY/REPOSITORY[:TAG|@DIGEST]
        reference: String,
        /// Select OS/architecture, such as linux/amd64
        #[arg(long)]
        platform: Option<String>,
        /// Select the local artifact representation
        #[arg(long, value_enum, default_value_t)]
        format: ContainerFormat,
        /// Write the result at this path
        #[arg(short = 'o', long)]
        output: Option<PathBuf>,
        /// Replace an existing destination
        #[arg(long)]
        force: bool,
        /// Override the registry HTTP(S) origin
        #[arg(
            long = "registry-origin",
            visible_alias = "hub",
            env = "AOS_REGISTRY_ORIGIN"
        )]
        hub: Option<String>,
        /// Use this registry access token (AOS_OCI_TOKEN, AOS_REGISTRY_TOKEN, or AOS_TOKEN env)
        #[arg(long, env = "AOS_OCI_TOKEN", hide_env_values = true)]
        token: Option<String>,
    },
    /// Push a verified definition or local OCI artifact
    Push {
        #[command(flatten)]
        direct: super::DirectUploadArgs,
        /// Container definition name or local OCI path
        source: String,
        /// AUTHORITY/REPOSITORY[:TAG|@DIGEST]
        reference: String,
        /// Select OS/architecture, such as linux/amd64
        #[arg(long)]
        platform: Option<String>,
        /// Try mounting blobs from this same-registry repository
        #[arg(long = "mount-from")]
        mount_from: Vec<String>,
        /// Override the registry HTTP(S) origin
        #[arg(
            long = "registry-origin",
            visible_alias = "hub",
            env = "AOS_REGISTRY_ORIGIN"
        )]
        hub: Option<String>,
        /// Use this registry access token (AOS_OCI_TOKEN, AOS_REGISTRY_TOKEN, or AOS_TOKEN env)
        #[arg(long, env = "AOS_OCI_TOKEN", hide_env_values = true)]
        token: Option<String>,
    },
    /// Emit the exact DSSE PAE bytes for an external signer
    PrepareSignature {
        /// Nix-generated publicationInputs directory
        inputs: PathBuf,
        /// Create the exact binary PAE payload at this path
        #[arg(short = 'o', long)]
        output: PathBuf,
    },
    /// Verify an external SSHSIG and assemble the signed publication bundle
    FinalizeSignature {
        /// Original Nix-generated publicationInputs directory
        inputs: PathBuf,
        /// Exact AOS trust identity: name:Ed25519:base64-key-blob
        #[arg(long)]
        signer: String,
        /// Armored SSHSIG over the exact prepared PAE bytes
        #[arg(long)]
        signature: PathBuf,
        /// Atomically create the final bundle directory at this path
        #[arg(short = 'o', long)]
        output: PathBuf,
    },
    /// Finalize a complete graph from an indexed signed AOS release
    Publish(Box<ContainerPublishArgs>),
}

/// Arguments for `aos container publish`.
#[derive(Args)]
pub struct ContainerPublishArgs {
    #[command(flatten)]
    pub direct: super::DirectUploadArgs,
    /// Container definition name
    pub name: String,
    /// AUTHORITY/[REGISTRY-SLUG/]REPOSITORY[:TAG|@DIGEST]
    pub reference: String,
    /// Canonical sidecar already committed in the signed AOS release
    #[arg(long)]
    pub release: PathBuf,
    /// Final OCI layout or archive containing every sidecar-declared object
    #[arg(long)]
    pub release_layout: PathBuf,
    /// Nix-generated unsigned signature-input.json
    #[arg(long)]
    pub signature_input: PathBuf,
    /// Hub registry slug that owns the destination repository
    #[arg(long)]
    pub registry: String,
    /// Try mounting blobs from this same-registry repository
    #[arg(long = "mount-from")]
    pub mount_from: Vec<String>,
    /// Expected mutable-tag resource version for compare-and-swap
    #[arg(long)]
    pub expected_tag_resource_version: Option<String>,
    /// Expected current mutable-tag digest for compare-and-swap
    #[arg(long)]
    pub expected_tag_digest: Option<String>,
    /// Stable retry identity shared by begin, commit, and recovery (auto-generated when omitted)
    #[arg(long)]
    pub idempotency_key: Option<String>,
    /// Upload the immutable graph into an existing unpublished registry candidate
    #[arg(long, requires = "registry_stage")]
    pub stage_only: bool,
    /// Exact shared registry candidate record containing this container graph
    #[arg(long)]
    pub registry_stage: Option<PathBuf>,
    /// Override the OCI Distribution origin
    #[arg(long, env = "AOS_REGISTRY_ORIGIN")]
    pub registry_origin: Option<String>,
    /// Seed credential sent only to the OCI Distribution origin
    #[arg(long, env = "AOS_REGISTRY_TOKEN", hide_env_values = true)]
    pub registry_token: Option<String>,
    /// Hub Connect control-plane origin
    #[arg(long, env = "AOS_HUB")]
    pub hub: Option<String>,
    /// Hub control-plane access token
    #[arg(long, env = "AOS_TOKEN", hide_env_values = true)]
    pub token: Option<String>,
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use clap::Parser as _;

    use super::*;
    use crate::cli::{Cli, Commands};

    #[test]
    fn parses_build_platform_format_and_remote_options() {
        let cli = Cli::try_parse_from([
            "aos",
            "container",
            "build",
            "aos",
            "--platform",
            "linux/amd64",
            "--format",
            "docker-archive",
            "--remote",
            "https://build.example",
        ])
        .expect("container build command");
        let Commands::Container { command } = cli.command else {
            panic!("expected container build command");
        };
        let ContainerCommand::Build {
            name,
            platform,
            format,
            remote,
            ..
        } = *command
        else {
            panic!("expected container build command");
        };
        assert_eq!(name, "aos");
        assert_eq!(platform.as_deref(), Some("linux/amd64"));
        assert_eq!(format, ContainerFormat::DockerArchive);
        assert_eq!(remote.as_deref(), Some("https://build.example"));
    }

    #[test]
    fn parses_daemonless_transfer_auth_and_output_options() {
        for origin_flag in ["--registry-origin", "--hub"] {
            let cli = Cli::try_parse_from([
                "aos",
                "container",
                "pull",
                "registry.example/aos:latest",
                origin_flag,
                "https://registry.example",
                "--token",
                "redacted",
                "--format",
                "oci-archive",
                "-o",
                "aos.tar",
            ])
            .expect("container pull command");
            let Commands::Container { command } = cli.command else {
                panic!("expected container pull command");
            };
            let ContainerCommand::Pull {
                reference,
                hub,
                token,
                format,
                output,
                ..
            } = *command
            else {
                panic!("expected container pull command");
            };
            assert_eq!(reference, "registry.example/aos:latest");
            assert_eq!(hub.as_deref(), Some("https://registry.example"));
            assert_eq!(token.as_deref(), Some("redacted"));
            assert_eq!(format, ContainerFormat::OciArchive);
            assert_eq!(output.as_deref(), Some(std::path::Path::new("aos.tar")));
        }
    }

    #[test]
    fn parses_same_registry_mount_sources_for_push() {
        let cli = Cli::try_parse_from([
            "aos",
            "container",
            "push",
            "image.oci.tar",
            "registry.example/team/aos:edge",
            "--mount-from",
            "team/base",
            "--mount-from",
            "team/runtime",
        ])
        .expect("container push command");
        let Commands::Container { command } = cli.command else {
            panic!("expected container push command");
        };
        let ContainerCommand::Push { mount_from, .. } = *command else {
            panic!("expected container push command");
        };
        assert_eq!(mount_from, ["team/base", "team/runtime"]);
    }

    #[test]
    fn verified_publish_requires_signed_and_concurrency_inputs() {
        let cli = Cli::try_parse_from([
            "aos",
            "container",
            "publish",
            "aos",
            "registry.example/aos:stable",
            "--release",
            "containers-v1-index.json",
            "--release-layout",
            "aos.signed.oci.tar",
            "--signature-input",
            "signature-input.json",
            "--registry",
            "core",
            "--idempotency-key",
            "release-42",
            "--stage-only",
            "--registry-stage",
            "stage.json",
            "--expected-tag-resource-version",
            "7",
            "--expected-tag-digest",
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "--registry-origin",
            "https://oci.example",
            "--registry-token",
            "registry-secret",
            "--hub",
            "https://hub.example",
            "--token",
            "hub-secret",
        ])
        .expect("verified publish command");
        let Commands::Container { command } = cli.command else {
            panic!("expected container publish command");
        };
        let ContainerCommand::Publish(args) = *command else {
            panic!("expected container publish command");
        };
        let ContainerPublishArgs {
            release,
            release_layout,
            signature_input,
            registry,
            idempotency_key,
            stage_only,
            registry_stage,
            expected_tag_resource_version,
            expected_tag_digest,
            registry_origin,
            registry_token,
            hub,
            token,
            ..
        } = *args;
        assert_eq!(release, PathBuf::from("containers-v1-index.json"));
        assert_eq!(release_layout, PathBuf::from("aos.signed.oci.tar"));
        assert_eq!(signature_input, PathBuf::from("signature-input.json"));
        assert_eq!(registry, "core");
        assert_eq!(idempotency_key.as_deref(), Some("release-42"));
        assert!(stage_only);
        assert_eq!(registry_stage, Some(PathBuf::from("stage.json")));
        assert_eq!(expected_tag_resource_version.as_deref(), Some("7"));
        assert!(expected_tag_digest.is_some());
        assert_eq!(registry_origin.as_deref(), Some("https://oci.example"));
        assert_eq!(registry_token.as_deref(), Some("registry-secret"));
        assert_eq!(hub.as_deref(), Some("https://hub.example"));
        assert_eq!(token.as_deref(), Some("hub-secret"));
    }

    #[test]
    fn upload_only_container_publication_requires_a_real_registry_candidate() {
        let error = Cli::try_parse_from([
            "aos",
            "container",
            "publish",
            "aos",
            "registry.example/aos:stable",
            "--release",
            "containers-v1-index.json",
            "--release-layout",
            "aos.signed.oci.tar",
            "--signature-input",
            "signature-input.json",
            "--registry",
            "example/main",
            "--idempotency-key",
            "release-42",
            "--stage-only",
        ])
        .err()
        .expect("an existing candidate is required before transfer");

        assert_eq!(
            error.kind(),
            clap::error::ErrorKind::MissingRequiredArgument
        );
        assert!(error.to_string().contains("--registry-stage"));
    }

    #[test]
    fn parses_private_key_free_external_signing_leaves() {
        let prepare = Cli::try_parse_from([
            "aos",
            "container",
            "prepare-signature",
            "/nix/store/publication-inputs",
            "--output",
            "/var/tmp/container.pae",
        ])
        .expect("container prepare-signature command");
        let Commands::Container { command } = prepare.command else {
            panic!("expected container prepare-signature command");
        };
        assert!(matches!(
            *command,
            ContainerCommand::PrepareSignature { .. }
        ));

        let finalize = Cli::try_parse_from([
            "aos",
            "container",
            "finalize-signature",
            "/nix/store/publication-inputs",
            "--signer",
            "release:Ed25519:AAAA",
            "--signature",
            "/var/tmp/container.pae.sig",
            "--output",
            "/var/tmp/final-container",
        ])
        .expect("container finalize-signature command");
        let Commands::Container { command } = finalize.command else {
            panic!("expected container finalize-signature command");
        };
        let ContainerCommand::FinalizeSignature {
            inputs,
            signer,
            signature,
            output,
        } = *command
        else {
            panic!("expected container finalize-signature command");
        };
        assert_eq!(inputs, PathBuf::from("/nix/store/publication-inputs"));
        assert_eq!(signer, "release:Ed25519:AAAA");
        assert_eq!(signature, PathBuf::from("/var/tmp/container.pae.sig"));
        assert_eq!(output, PathBuf::from("/var/tmp/final-container"));
    }

    #[test]
    fn verified_publish_allows_omitting_idempotency_key() {
        let cli = Cli::try_parse_from([
            "aos",
            "container",
            "publish",
            "aos",
            "registry.example/aos:stable",
            "--release",
            "containers-v1-index.json",
            "--release-layout",
            "aos.signed.oci.tar",
            "--signature-input",
            "signature-input.json",
            "--registry",
            "core",
        ])
        .expect("verified publish command parses without --idempotency-key");
        let Commands::Container { command } = cli.command else {
            panic!("expected container publish command");
        };
        let ContainerCommand::Publish(args) = *command else {
            panic!("expected container publish command");
        };
        assert_eq!(args.idempotency_key, None);
    }

    #[test]
    fn system_image_semantics_remain_separate() {
        let cli = Cli::try_parse_from(["aos", "image", "list", "--registry", "core"])
            .expect("system image command");
        assert!(matches!(cli.command, Commands::Image { .. }));
    }
}
