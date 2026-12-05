//! Entry point for `aos-sbx-init` (PID 1 inside a sandbox).

use std::process::ExitCode;

fn main() -> ExitCode {
    match aos_sbx_init::init_engine::run_init() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("aos-sbx-init: {err}");
            ExitCode::FAILURE
        }
    }
}
