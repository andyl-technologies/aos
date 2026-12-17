//! Domain-separated configuration signature authentication.
//!
//! Secure first-boot provisioning verifies exact `host.nix` bytes in the
//! initrd before complete evaluation for either initrd or stage 2.
//! Manual configuration-evaluation commands can use the same implementation
//! to verify a detached signature over a standalone `host.nix`.
//!
//! Both paths verify delivered bytes against an image-baked
//! `trusted-config-keys.d/<op>.pub` set. An unsigned, badly signed, or
//! untrusted input yields no [`HostNixTrust`].
//!
//! ```text
//! authenticate_host_nix(bytes, detached_sig, trusted_dirs):
//!   keys = every trusted-config-keys.d/<op>.pub line across trusted_dirs
//!   if keys empty                       -> Err(NoTrustedKeys)
//!   if detached_sig absent              -> Err(MissingSignature)
//!   for key in keys:
//!     if verify(bytes, sig, key, "aos-config"): return Trusted{operator_key, operator_id}
//!   Err(Untrusted)
//! ```
//!
//! Host modules use [`CONFIG_SIGNATURE_NAMESPACE`], which is distinct from the
//! `git` namespace and therefore prevents cross-protocol signature replay.

use std::fmt;
use std::path::{Path, PathBuf};

use aos_sshsig::TrustedEd25519Key;

const REVOKED_LINE_PREFIX: &str = "# revoked:";
const MAX_PAYLOAD_BYTES: usize = crate::bundle::MAX_BUNDLE_BYTES as usize;
const MAX_TRUST_TEXT_BYTES: usize = 64 * 1024;

/// SSHSIG namespace for operator `host.nix` signatures.
///
/// A namespace mismatch causes verification to fail, preventing a signature
/// created for another protocol from authorizing host configuration.
pub const CONFIG_SIGNATURE_NAMESPACE: &str = "aos-config";

/// The image-baked operator trust-anchor directory.
pub const TRUSTED_CONFIG_KEYS_DIR: &str = "/etc/apm/trusted-config-keys.d";

/// A successful `host.nix` authentication.
///
/// Carries exactly the provenance the manifest's `inputs.host_nix` and the
/// `gen-attestation/v1` record need: the operator id whose key file matched and
/// that key's short fingerprint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostNixTrust {
    /// The `trusted-config-keys.d/<op>.pub` operator id that verified the
    /// signature.
    pub operator_id: String,
    /// Short fingerprint of the matching key
    /// (8 hex chars). Recorded as `host_nix.operator_key`.
    pub operator_key: String,
}

/// Why a `host.nix` failed detached-signature authentication.
///
/// Every variant is fail-closed: the caller emits no manifest and the box stays
/// on the prior generation. The variants are distinguished so the operability
/// surface can name the precise reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostNixTrustError {
    /// No `trusted-config-keys.d/<op>.pub` anchor exists at all — the image was
    /// built without any operator config key, so no `host.nix` can be trusted.
    NoTrustedKeys,
    /// The operator supplied `host.nix` but no detached `host.nix.sig`.
    MissingSignature,
    /// A signature was present but matched no trusted operator key (wrong key,
    /// tampered bytes, wrong namespace, or malformed armor).
    Untrusted,
}

impl fmt::Display for HostNixTrustError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HostNixTrustError::NoTrustedKeys => f.write_str(
                "no trusted config key is baked into the image (trusted-config-keys.d is empty); \
                 refusing to trust any host.nix",
            ),
            HostNixTrustError::MissingSignature => {
                f.write_str("host.nix has no detached signature (host.nix.sig); refusing to eval")
            }
            HostNixTrustError::Untrusted => f.write_str(
                "host.nix signature does not match any trusted config key; refusing to eval",
            ),
        }
    }
}

impl std::error::Error for HostNixTrustError {}

/// Authenticate `host.nix` bytes against an image-baked trust-anchor set.
///
/// `trusted_dirs` are the directories that hold `trusted-config-keys.d/<op>.pub`
/// files (typically `[<writable>, /etc/apm/trusted-config-keys.d]`). Every
/// operator key across every file is collected with `# revoked:` masking and
/// rotation overlap. The detached
/// signature is an armored SSHSIG (`-----BEGIN SSH SIGNATURE-----`) produced by
/// `ssh-keygen -Y sign -n aos-config`.
///
/// Verification succeeds the moment any trusted key validates the signature
/// over `host_nix` in the `aos-config` namespace, returning the matching
/// operator's id and key fingerprint.
///
/// # Errors
///
/// Returns [`HostNixTrustError::NoTrustedKeys`] when no operator anchor exists,
/// [`HostNixTrustError::MissingSignature`] when `detached_sig` is `None`, and
/// [`HostNixTrustError::Untrusted`] when a present signature matches no trusted
/// key. The function never returns `Ok` for an unverified payload — it is
/// fail-closed by construction.
pub fn authenticate_host_nix(
    host_nix: &[u8],
    detached_sig: Option<&str>,
    trusted_dirs: &[PathBuf],
) -> Result<HostNixTrust, HostNixTrustError> {
    authenticate_config_payload(
        host_nix,
        detached_sig,
        trusted_dirs,
        CONFIG_SIGNATURE_NAMESPACE,
    )
}

/// Authenticate arbitrary configuration bytes in a caller-selected SSHSIG
/// namespace.
///
/// Callers must use a stable, domain-separated namespace. First boot uses
/// [`CONFIG_SIGNATURE_NAMESPACE`] over the exact host module bytes.
///
/// # Errors
///
/// Returns the same fail-closed errors as [`authenticate_host_nix`].
pub fn authenticate_config_payload(
    payload: &[u8],
    detached_sig: Option<&str>,
    trusted_dirs: &[PathBuf],
    namespace: &str,
) -> Result<HostNixTrust, HostNixTrustError> {
    let candidates = collect_trusted_config_keys(trusted_dirs);
    authenticate_candidates(payload, detached_sig, candidates, namespace)
}

/// An explicit binding between an operator identifier and a trust-anchor key file.
///
/// Immutable Nix store key files carry a content hash in their filename
/// (`<nix-hash>-aos-metadata-trust-<sha256>.pub`) rather than `<operator_id>.pub`.
/// Pairing the file path with its declared `operator_id` preserves strict
/// operator-prefix matching without depending on the store basename.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedConfigKeyFile {
    /// Expected operator identifier on every non-revoked key line in `path`.
    pub operator_id: String,
    /// Path to the immutable or staged `.pub` key file.
    pub path: PathBuf,
}

/// Authenticates configuration bytes against exact immutable anchor files.
///
/// This form derives each operator identifier from the `<op>.pub` filename.
/// Callers staging keys under hashed Nix store filenames must use
/// [`authenticate_config_payload_key_files`] with explicit operator bindings.
///
/// # Errors
///
/// Returns the same fail-closed errors as [`authenticate_config_payload`].
pub fn authenticate_config_payload_files(
    payload: &[u8],
    detached_sig: Option<&str>,
    trusted_files: &[PathBuf],
    namespace: &str,
) -> Result<HostNixTrust, HostNixTrustError> {
    let candidates = collect_trusted_config_key_files(trusted_files);
    authenticate_candidates(payload, detached_sig, candidates, namespace)
}

/// Authenticates configuration bytes against anchor files with explicit
/// operator identifiers.
///
/// Each [`TrustedConfigKeyFile`] binds a key file path to the exact operator
/// identifier that key lines inside the file must carry, allowing content-
/// addressed store paths whose basenames include store hashes.
///
/// # Errors
///
/// Returns the same fail-closed errors as [`authenticate_config_payload`].
pub fn authenticate_config_payload_key_files(
    payload: &[u8],
    detached_sig: Option<&str>,
    trusted_files: &[TrustedConfigKeyFile],
    namespace: &str,
) -> Result<HostNixTrust, HostNixTrustError> {
    let candidates = collect_trusted_config_key_bindings(trusted_files);
    authenticate_candidates(payload, detached_sig, candidates, namespace)
}

fn authenticate_candidates(
    payload: &[u8],
    detached_sig: Option<&str>,
    candidates: Vec<TrustedEd25519Key>,
    namespace: &str,
) -> Result<HostNixTrust, HostNixTrustError> {
    if candidates.is_empty() {
        return Err(HostNixTrustError::NoTrustedKeys);
    }
    let Some(sig) = detached_sig else {
        return Err(HostNixTrustError::MissingSignature);
    };
    let Ok(matched) = aos_sshsig::verify_armored_namespace(sig, payload, &candidates, namespace)
    else {
        return Err(HostNixTrustError::Untrusted);
    };
    Ok(HostNixTrust {
        operator_id: matched.name().to_owned(),
        operator_key: matched.fingerprint_hex8(),
    })
}

/// Authenticate the `host.nix` file at `host_nix_path`, reading the sibling
/// `host.nix.sig` when present (the on-disk shape `aos-eval.service` stages).
///
/// `host_nix_path` points at the exact bytes staged into the evaluator root;
/// the detached signature is read from
/// `<host_nix_path>.sig` if it exists. The bytes hashed and verified are the
/// exact file contents, matching the recorded `host_nix.content_hash`.
///
/// # Errors
///
/// Returns [`HostNixTrustError`] for every gate failure. An unreadable
/// `host.nix` file or signature is treated as a missing payload and maps to
/// [`HostNixTrustError::MissingSignature`] (no signature could be read), keeping
/// the gate fail-closed without surfacing an I/O error to the trust decision.
pub fn authenticate_host_nix_file(
    host_nix_path: &Path,
    trusted_dirs: &[PathBuf],
) -> Result<HostNixTrust, HostNixTrustError> {
    let Ok(bytes) = aos_fs::read_regular(
        host_nix_path,
        aos_fs::RegularReadOptions::follow(MAX_PAYLOAD_BYTES),
    ) else {
        return Err(HostNixTrustError::MissingSignature);
    };
    if bytes.starts_with(b"# aos.config-bundle/v1 ") {
        let parent = host_nix_path
            .parent()
            .ok_or(HostNixTrustError::MissingSignature)?;
        let bundle_bytes = aos_fs::read_regular(
            &parent.join(crate::bundle::BUNDLE_FILE),
            aos_fs::RegularReadOptions::follow(MAX_PAYLOAD_BYTES),
        )
        .map_err(|_| HostNixTrustError::MissingSignature)?;
        let bundle = crate::bundle::parse(&bundle_bytes)
            .map_err(|_| HostNixTrustError::Untrusted)?
            .ok_or(HostNixTrustError::Untrusted)?;
        if bytes != bundle.host_module(&bundle_bytes).as_bytes()
            || bundle
                .verify_tree(&parent.join(crate::bundle::SOURCE_DIR))
                .is_err()
        {
            return Err(HostNixTrustError::Untrusted);
        }
        let signature = ["config-bundle.json.sig", "user-data.sig", "host.nix.sig"]
            .into_iter()
            .find_map(|name| {
                aos_fs::read_regular_to_string(
                    &parent.join(name),
                    aos_fs::RegularReadOptions::follow(MAX_TRUST_TEXT_BYTES),
                )
                .ok()
            });
        return authenticate_host_nix(&bundle_bytes, signature.as_deref(), trusted_dirs);
    }
    let sig_path = sig_path_for(host_nix_path);
    let sig = aos_fs::read_regular_to_string(
        &sig_path,
        aos_fs::RegularReadOptions::follow(MAX_TRUST_TEXT_BYTES),
    )
    .ok();
    authenticate_host_nix(&bytes, sig.as_deref(), trusted_dirs)
}

/// The detached-signature path for a `host.nix` file: `<path>.sig`.
fn sig_path_for(host_nix_path: &Path) -> PathBuf {
    let mut name = host_nix_path.as_os_str().to_owned();
    name.push(".sig");
    PathBuf::from(name)
}

/// Collect every `(operator_id, key_line, fingerprint)` triple from the
/// `trusted-config-keys.d/<op>.pub` files across `trusted_dirs`.
///
/// Each `<op>.pub` file is an operator anchor; its lines are
/// `<op>:Ed25519:<base64>`, parsed and revocation-filtered by
/// Operator ids are discovered by enumerating `*.pub` filenames, so the gate
/// need not be told which operator signed.
fn collect_trusted_config_keys(trusted_dirs: &[PathBuf]) -> Vec<TrustedEd25519Key> {
    let files = operator_ids(trusted_dirs)
        .into_iter()
        .flat_map(|operator_id| {
            trusted_dirs
                .iter()
                .map(move |directory| directory.join(format!("{operator_id}.pub")))
        })
        .collect::<Vec<_>>();
    collect_trusted_config_key_files(&files)
}

fn collect_trusted_config_key_files(trusted_files: &[PathBuf]) -> Vec<TrustedEd25519Key> {
    let bindings = trusted_files
        .iter()
        .filter_map(|path| {
            let operator_id = path
                .file_name()
                .and_then(|name| name.to_str())
                .and_then(|name| name.strip_suffix(".pub"))
                .filter(|name| !name.is_empty())?;
            Some(TrustedConfigKeyFile {
                operator_id: operator_id.to_owned(),
                path: path.clone(),
            })
        })
        .collect::<Vec<_>>();
    collect_trusted_config_key_bindings(&bindings)
}

fn collect_trusted_config_key_bindings(
    trusted_files: &[TrustedConfigKeyFile],
) -> Vec<TrustedEd25519Key> {
    let mut revoked = Vec::new();
    let mut candidates = Vec::new();

    for binding in trusted_files {
        if binding.operator_id.is_empty() {
            continue;
        }
        let Ok(contents) = aos_fs::read_regular_to_string(
            &binding.path,
            aos_fs::RegularReadOptions::follow(MAX_TRUST_TEXT_BYTES),
        ) else {
            continue;
        };
        for line in contents
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
        {
            if let Some(revoked_key) = revoked_key_line(line) {
                if !revoked.contains(&revoked_key) {
                    revoked.push(revoked_key);
                }
                continue;
            }
            let Ok(parsed) = TrustedEd25519Key::parse(line) else {
                continue;
            };
            if parsed.name() == binding.operator_id {
                candidates.push(parsed);
            }
        }
    }

    let mut out = Vec::new();
    for key in candidates {
        if revoked.contains(&key) || out.contains(&key) {
            continue;
        }
        out.push(key);
    }
    out
}

fn revoked_key_line(line: &str) -> Option<TrustedEd25519Key> {
    let key = line.strip_prefix(REVOKED_LINE_PREFIX)?.trim();
    TrustedEd25519Key::parse(key).ok()
}

/// Operator ids present across `trusted_dirs`, derived from `<op>.pub`
/// filenames. Deduplicated, sorted for deterministic scan order.
fn operator_ids(trusted_dirs: &[PathBuf]) -> Vec<String> {
    let mut ids: Vec<String> = Vec::new();
    for dir in trusted_dirs {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            if let Some(op) = name.strip_suffix(".pub")
                && !op.is_empty()
                && !ids.iter().any(|existing| existing == op)
            {
                ids.push(op.to_string());
            }
        }
    }
    ids.sort();
    ids
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::SigningKey;
    use tempfile::TempDir;

    use super::*;

    fn enrolled_operator(directory: &Path, operator_id: &str, seed: u8) -> SigningKey {
        let private = SigningKey::from_bytes(&[seed; 32]);
        let key_line = aos_sshsig::trusted_key_line(operator_id, &private.verifying_key());

        std::fs::create_dir_all(directory).expect("create trust directory");
        std::fs::write(
            directory.join(format!("{operator_id}.pub")),
            format!("{key_line}\n"),
        )
        .expect("write trust anchor");
        private
    }

    fn signature(private: &SigningKey, namespace: &str, payload: &[u8]) -> String {
        aos_sshsig::sign_armored_namespace(payload, private, namespace)
    }

    #[test]
    fn exact_payload_and_namespace_select_the_enrolled_operator() {
        let temporary = TempDir::new().expect("temporary trust directory");
        let keys = temporary.path().join("trusted-config-keys.d");
        enrolled_operator(&keys, "alice", 7);
        let bob = enrolled_operator(&keys, "bob", 11);
        let payload = b"{ aos.host.hostname = \"node\"; }";
        let detached = signature(&bob, CONFIG_SIGNATURE_NAMESPACE, payload);

        let trusted = authenticate_host_nix(payload, Some(&detached), &[keys.clone()])
            .expect("enrolled operator authenticates the exact payload");
        assert_eq!(trusted.operator_id, "bob");
        let trusted = authenticate_config_payload_files(
            payload,
            Some(&detached),
            &[keys.join("alice.pub"), keys.join("bob.pub")],
            CONFIG_SIGNATURE_NAMESPACE,
        )
        .expect("exact anchor files authenticate without directory materialization");
        assert_eq!(trusted.operator_id, "bob");

        assert_eq!(
            authenticate_host_nix(b"changed", Some(&detached), &[keys.clone()]),
            Err(HostNixTrustError::Untrusted)
        );
        let wrong_namespace = signature(&bob, "git", payload);
        assert_eq!(
            authenticate_host_nix(payload, Some(&wrong_namespace), &[keys]),
            Err(HostNixTrustError::Untrusted)
        );
    }

    #[test]
    fn revoked_and_missing_anchors_cannot_authorize_configuration() {
        let temporary = TempDir::new().expect("temporary trust directory");
        let keys = temporary.path().join("trusted-config-keys.d");
        let private = enrolled_operator(&keys, "operator", 19);
        let anchor = std::fs::read_to_string(keys.join("operator.pub")).expect("trust anchor");
        std::fs::write(
            keys.join("operator.pub"),
            format!("{anchor}# revoked: {}", anchor.trim()),
        )
        .expect("revoke trust anchor");
        let payload = b"configuration";
        let detached = signature(&private, CONFIG_SIGNATURE_NAMESPACE, payload);

        assert_eq!(
            authenticate_host_nix(payload, Some(&detached), &[keys]),
            Err(HostNixTrustError::NoTrustedKeys)
        );
        assert_eq!(
            authenticate_host_nix(payload, Some(&detached), &[temporary.path().join("empty")]),
            Err(HostNixTrustError::NoTrustedKeys)
        );
    }
    #[test]
    fn signed_bundle_authentication_covers_every_source_and_wrapper() {
        let temporary = TempDir::new().expect("temporary bundle directory");
        let keys = temporary.path().join("trusted-config-keys.d");
        let private = enrolled_operator(&keys, "operator", 23);
        let payload = br#"{"schema":"aos.config-bundle/v1","entrypoint":"host.nix","files":{"host.nix":"e30K","data/settings.json":"e30K"}}"#;
        let bundle = crate::bundle::parse(payload).unwrap().unwrap();
        let source = temporary.path().join(crate::bundle::SOURCE_DIR);
        bundle.materialize(&source).unwrap();
        let host = temporary.path().join("host.nix");
        std::fs::write(&host, bundle.host_module(payload)).unwrap();
        std::fs::write(temporary.path().join(crate::bundle::BUNDLE_FILE), payload).unwrap();
        std::fs::write(
            temporary.path().join("config-bundle.json.sig"),
            signature(&private, CONFIG_SIGNATURE_NAMESPACE, payload),
        )
        .unwrap();

        assert!(authenticate_host_nix_file(&host, &[keys.clone()]).is_ok());
        std::fs::write(source.join("data/settings.json"), b"changed").unwrap();
        assert_eq!(
            authenticate_host_nix_file(&host, &[keys.clone()]),
            Err(HostNixTrustError::Untrusted)
        );
        std::fs::write(source.join("data/settings.json"), b"{}\n").unwrap();
        std::fs::write(&host, b"import ./source/host.nix\n").unwrap();
        assert!(authenticate_host_nix_file(&host, &[keys]).is_err());
    }

    #[test]
    fn hashed_nix_store_key_filenames_authenticate_with_explicit_operator_id() {
        let temporary = TempDir::new().expect("temporary store directory");
        let ops_key = SigningKey::from_bytes(&[31; 32]);
        let key_line = aos_sshsig::trusted_key_line("ops", &ops_key.verifying_key());
        let hashed_store_file = temporary.path().join(
            "0123456789abcdef0123456789abcdef-aos-metadata-trust-9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08.pub",
        );
        std::fs::write(&hashed_store_file, format!("{key_line}\n")).expect("write hashed anchor");

        let payload = b"{ aos.host.hostname = \"signed-node\"; }";
        let detached = signature(&ops_key, CONFIG_SIGNATURE_NAMESPACE, payload);

        // Filename-derived matching skips lines whose operator prefix differs
        // from the Nix store basename.
        assert_eq!(
            authenticate_config_payload_files(
                payload,
                Some(&detached),
                std::slice::from_ref(&hashed_store_file),
                CONFIG_SIGNATURE_NAMESPACE,
            ),
            Err(HostNixTrustError::NoTrustedKeys)
        );

        // Explicit operator binding authenticates the exact payload against the
        // hashed store file and still rejects mismatched operator bindings.
        let trusted = authenticate_config_payload_key_files(
            payload,
            Some(&detached),
            &[TrustedConfigKeyFile {
                operator_id: "ops".into(),
                path: hashed_store_file.clone(),
            }],
            CONFIG_SIGNATURE_NAMESPACE,
        )
        .expect("explicit operator binding authenticates hashed store key file");
        assert_eq!(trusted.operator_id, "ops");

        assert_eq!(
            authenticate_config_payload_key_files(
                payload,
                Some(&detached),
                &[TrustedConfigKeyFile {
                    operator_id: "other".into(),
                    path: hashed_store_file,
                }],
                CONFIG_SIGNATURE_NAMESPACE,
            ),
            Err(HostNixTrustError::NoTrustedKeys)
        );
    }
}
