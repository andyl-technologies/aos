//! Strict OpenSSH SSHSIG ASCII armor framing and encoding.

use base64::Engine as _;

use crate::SshSigError;

pub(crate) const ARMOR_BEGIN: &str = "-----BEGIN SSH SIGNATURE-----";
pub(crate) const ARMOR_END: &str = "-----END SSH SIGNATURE-----";

/// Encodes raw SSHSIG wire bytes as canonical 70-column armored text.
pub(crate) fn encode_armor_blob(blob: &[u8]) -> String {
    let body = base64::engine::general_purpose::STANDARD.encode(blob);
    let mut armored = String::from(ARMOR_BEGIN);
    armored.push('\n');
    for chunk in body.as_bytes().chunks(70) {
        armored.extend(chunk.iter().map(|&byte| char::from(byte)));
        armored.push('\n');
    }
    armored.push_str(ARMOR_END);
    armored
}

/// Extracts the base64 body from an armored SSHSIG block, enforcing strict
/// delimiter framing with no leading, blank-interior, duplicate, or trailing
/// non-whitespace content.
pub(crate) fn extract_strict_armor_body(armored: &str) -> Result<String, SshSigError> {
    let mut lines = armored.lines().map(str::trim);

    // Allow only blank lines before ARMOR_BEGIN.
    let mut saw_begin = false;
    for line in lines.by_ref() {
        if line.is_empty() {
            continue;
        }
        if line == ARMOR_BEGIN {
            saw_begin = true;
            break;
        }
        return Err(SshSigError::MalformedArmor {
            reason: "unexpected content before BEGIN SSH SIGNATURE",
        });
    }
    if !saw_begin {
        return Err(SshSigError::MalformedArmor {
            reason: "missing BEGIN SSH SIGNATURE delimiter",
        });
    }

    let mut body = String::new();
    let mut saw_end = false;
    for line in lines.by_ref() {
        if line == ARMOR_END {
            saw_end = true;
            break;
        }
        if line == ARMOR_BEGIN {
            return Err(SshSigError::MalformedArmor {
                reason: "duplicate BEGIN SSH SIGNATURE delimiter",
            });
        }
        if line.is_empty() {
            return Err(SshSigError::MalformedArmor {
                reason: "blank line inside armored signature body",
            });
        }
        body.push_str(line);
    }

    if !saw_end {
        return Err(SshSigError::MalformedArmor {
            reason: "missing END SSH SIGNATURE delimiter",
        });
    }
    if body.is_empty() {
        return Err(SshSigError::MalformedArmor {
            reason: "empty armored signature body",
        });
    }

    for trailing in lines {
        if !trailing.is_empty() {
            return Err(SshSigError::MalformedArmor {
                reason: "unexpected trailing content after END SSH SIGNATURE",
            });
        }
    }

    Ok(body)
}
