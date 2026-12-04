//! Privileged attachment mounting and replacement helper (`aos-sbx-bind`).

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match aos_sandbox::bind_helper::run_bind_helper(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err((code, msg)) => {
            eprintln!("aos-sbx-bind: {msg}");
            ExitCode::from(u8::try_from(code).unwrap_or(1))
        }
    }
}
