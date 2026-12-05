//! Entry point for `aos-sandboxd`.

use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    let config = aos_sandbox::daemon_server::DaemonConfig::from_env();
    match aos_sandbox::daemon_server::run_daemon(config).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("aos-sandboxd: {err}");
            ExitCode::FAILURE
        }
    }
}
