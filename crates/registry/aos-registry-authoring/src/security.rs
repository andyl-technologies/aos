//! Loads producer signing keys and creates OpenSSH detached signatures.
//!
//! Delegates to `aos_registry_client::security` (compiled with its `signing`
//! feature) so producer and test-fixture signing share one implementation.

pub use aos_registry_client::security::{public_ed25519_blob, sign_payload_signature};

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::TempDir;

    use super::*;

    /// A valid key with a non-canonical tail must still be read. The most
    /// common offender is the double trailing newline `op item get ... |
    /// jq -r .value` produces (1Password stores the key already newline-
    /// terminated and `jq -r` appends a second one), but trailing spaces and
    /// CRLF are equally fatal to the strict `ssh-key` reader. Both the
    /// public-key derivation and the signing path trim before parsing.
    #[test]
    fn reads_openssh_key_with_noncanonical_trailing_whitespace() {
        let keypair = crate::sshkey::Ed25519Keypair::from_seed([23_u8; 32]);
        let canonical = keypair.to_openssh_private_key("louis");
        assert!(canonical.ends_with("-----\n") && !canonical.ends_with("-----\n\n"));

        let expected_blob = keypair.public_key_base64();
        let temp = TempDir::new().unwrap();

        for (label, contents) in [
            ("double newline (jq -r)", format!("{canonical}\n")),
            ("trailing spaces", format!("{canonical}   ")),
            ("crlf blank line", format!("{canonical}\r\n\r\n")),
            ("no trailing newline", canonical.trim_end().to_string()),
        ] {
            let path = temp.path().join("key");
            fs::write(&path, &contents).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            }

            let blob = public_ed25519_blob(&path)
                .unwrap_or_else(|err| panic!("public_ed25519_blob failed for {label}: {err:#}"));
            assert_eq!(blob, expected_blob, "wrong blob for {label}");

            sign_payload_signature(&path, "git", b"payload")
                .unwrap_or_else(|err| panic!("sign_payload_signature failed for {label}: {err:#}"));
        }
    }
}
