//! Entry point for `aos-sbx-rootfs`.

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match aos_sandbox::rootfs::run_rootfs_helper(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err((code, msg)) => {
            eprintln!("{msg}");
            ExitCode::from(u8::try_from(code).unwrap_or(1))
        }
    }
}
