//! Assembles bounded certificate-source JSON into validated PEM on stdout.
//!
//! Accepts `[ { "kind": "store-file", "path": "/nix/store/.../ca.pem" } ]`
//! on stdin. Diagnostics go to stderr; stdout contains only bundle bytes.

use std::io::{self, Write as _};

use anyhow::{Result, bail, ensure};
use aos_configuration_image::{certificate_bundle, model::CertificatePart};
use aos_core::io::{BoundedReadError, read_bounded};

fn main() {
    if let Err(error) = run() {
        eprintln!("aos-certificate-bundle: {error:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    ensure!(
        std::env::args_os().len() == 1,
        "expected certificate-source JSON on stdin"
    );
    let input = match read_bounded(io::stdin(), 1024 * 1024) {
        Ok(bytes) => bytes,
        Err(BoundedReadError::ExceedsLimit { .. }) => {
            bail!("certificate input exceeds its JSON bound");
        }
        Err(BoundedReadError::Io(error)) => return Err(error.into()),
    };
    let parts: Vec<CertificatePart> = serde_json::from_slice(&input)?;
    io::stdout().write_all(&certificate_bundle(&parts)?)?;
    Ok(())
}
