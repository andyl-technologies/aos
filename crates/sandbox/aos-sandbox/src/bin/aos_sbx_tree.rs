//! Privileged workspace seed, immutable export, and view helper (`aos-sbx-tree`).

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match aos_sandbox::tree_helper::run_tree_helper(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err((code, msg)) => {
            eprintln!("aos-sbx-tree: {msg}");
            ExitCode::from(u8::try_from(code).unwrap_or(1))
        }
    }
}
