//! Privileged console log and trusted audit event streaming helper (`aos-sbx-logs`).

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match aos_sandbox::logs_helper::run_logs_helper(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err((code, msg)) => {
            eprintln!("aos-sbx-logs: {msg}");
            ExitCode::from(u8::try_from(code).unwrap_or(1))
        }
    }
}
