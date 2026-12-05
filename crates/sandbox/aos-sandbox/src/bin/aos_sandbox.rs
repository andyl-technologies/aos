//! Entry point for `aos-sandbox`.

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = aos_sandbox::cli_app::run_cli(&args);
    ExitCode::from(u8::try_from(code).unwrap_or(1))
}
