//! Package runtime attestation subcommands for `apm attest`.

use std::path::PathBuf;

use clap::{Subcommand, ValueEnum};

#[derive(Subcommand)]
pub enum AttestCommand {
    /// Produce a TPM quote over the package PCR set
    Quote {
        /// Verifier nonce as an even-length hex string
        #[arg(long)]
        nonce: Option<String>,
        /// File containing the verifier nonce as hex
        #[arg(long)]
        nonce_file: Option<PathBuf>,
        /// Directory where quote artifacts are written
        #[arg(long)]
        output_dir: PathBuf,
    },
    /// Enroll a quote identity into a verifier trust catalog
    Enroll {
        /// Directory containing a quote bundle with AK/EK identity files
        #[arg(long)]
        quote_dir: PathBuf,
        /// Human-readable fleet node or TPM label
        #[arg(long)]
        label: String,
        /// Enrollment proof workflow used for this identity
        #[arg(long, value_enum)]
        method: AttestEnrollmentMethod,
        /// File containing the credential-activation, privacy-CA, or OOB proof
        #[arg(long = "evidence-file")]
        evidence_file: PathBuf,
        /// Verifier quote identity catalog to create or update
        #[arg(long = "catalog-file")]
        catalog_file: PathBuf,
    },
    /// Verify a package event log against a PCR 15 value or quote bundle
    Verify {
        /// Use system registry metadata
        #[arg(long)]
        system: bool,
        /// Package event log JSONL path
        #[arg(long)]
        event_log: PathBuf,
        /// Quoted PCR 15 value as SHA-256 hex
        #[arg(long)]
        pcr15: Option<String>,
        /// Directory containing an unauthenticated quote bundle
        #[arg(long)]
        quote_dir: Option<PathBuf>,
        /// Verifier nonce as an even-length hex string
        #[arg(long)]
        nonce: Option<String>,
        /// File containing the verifier nonce as hex
        #[arg(long)]
        nonce_file: Option<PathBuf>,
        /// Pinned quote identity catalog JSON file
        #[arg(long = "quote-identity-file")]
        quote_identity_files: Vec<PathBuf>,
        /// Additional golden measurement catalog JSON file
        #[arg(long = "catalog-file")]
        catalog_files: Vec<PathBuf>,
        /// Expected PCR 15 value before package measurements
        #[arg(long, conflicts_with = "pcr15_baseline_file")]
        pcr15_baseline: Option<String>,
        /// File containing the expected PCR 15 value before package measurements
        #[arg(long, conflicts_with = "pcr15_baseline")]
        pcr15_baseline_file: Option<PathBuf>,
        /// Atomically replace this file with the JSON verification result
        #[arg(long, requires = "json")]
        result_file: Option<PathBuf>,
        /// Generation-attestation JSON record to verify after CEL replay
        #[arg(long)]
        generation_attestation: Option<PathBuf>,
        /// Verifier-owned boot and host-trust policy for generation evidence
        #[arg(long, requires = "generation_attestation")]
        generation_policy_file: Option<PathBuf>,
    },
    /// Print the package golden measurement catalog
    Catalog {
        /// Use system registry metadata
        #[arg(long)]
        system: bool,
        /// Additional golden measurement catalog JSON file
        #[arg(long = "catalog-file")]
        catalog_files: Vec<PathBuf>,
    },
}

impl AttestCommand {
    pub(super) fn is_system(&self) -> bool {
        match self {
            AttestCommand::Verify { system, .. } => *system,
            AttestCommand::Catalog { system, .. } => *system,
            AttestCommand::Quote { .. } | AttestCommand::Enroll { .. } => false,
        }
    }
}

/// Enrollment proof workflows accepted by `apm attest enroll`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum AttestEnrollmentMethod {
    /// TPM credential activation was completed outside this verifier.
    CredentialActivation,
    /// A privacy CA certified the AK/EK binding.
    PrivacyCa,
    /// An operator supplied an equivalent out-of-band TPM enrollment proof.
    OutOfBand,
}

impl AttestEnrollmentMethod {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            AttestEnrollmentMethod::CredentialActivation => "credential-activation",
            AttestEnrollmentMethod::PrivacyCa => "privacy-ca",
            AttestEnrollmentMethod::OutOfBand => "out-of-band",
        }
    }
}
