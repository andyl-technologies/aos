//! Unprivileged Nix 2.24.12 worker-protocol proxy (`aos-sbx-nixproxy`).

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match aos_sandbox::nix_proxy_server::run_nix_proxy(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err((code, msg)) => {
            eprintln!("aos-sbx-nixproxy: {msg}");
            ExitCode::from(u8::try_from(code).unwrap_or(1))
        }
    }
}
