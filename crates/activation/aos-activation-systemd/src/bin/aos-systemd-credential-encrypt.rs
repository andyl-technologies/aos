//! Encrypts credentials with an exact retained systemd-creds executable.

#![forbid(unsafe_code)]

use aos_activation_systemd::credential_encryption;

fn main() {
    let arguments = std::env::args_os().skip(1).collect::<Vec<_>>();
    if let Err(error) = credential_encryption::run(&arguments) {
        eprintln!("aos-systemd-credential-encrypt: {error:#}");
        std::process::exit(1);
    }
}
