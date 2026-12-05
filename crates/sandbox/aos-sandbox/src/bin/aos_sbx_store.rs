//! Privileged Nix store closure and GC-root reconciliation helper (`aos-sbx-store`).

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match aos_sandbox::store_helper::run_store_helper(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err((code, msg)) => {
            eprintln!("aos-sbx-store: {msg}");
            ExitCode::from(u8::try_from(code).unwrap_or(1))
        }
    }
}
