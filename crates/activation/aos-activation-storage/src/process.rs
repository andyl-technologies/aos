//! Exact executable validation and bounded process execution.

use std::io::Write as _;
use std::path::Path;
use std::process::Output;

use anyhow::Result;
pub(crate) use aos_activation::provider::CommandDeadlineExpired;
use aos_activation::provider::run_store_executable;

const MAX_OUTPUT_BYTES: u64 = 256 * 1024;

/// Runs an immutable executable with cleared environment and bounded I/O.
///
/// # Errors
/// Returns an error for a non-store path, unavailable executable, failed process
/// transport, output overflow, or expired deadline.
#[allow(clippy::disallowed_methods)]
pub fn run_native(path: &Path, arguments: &[&str], remaining_millis: u64) -> Result<Output> {
    // Native tools have their own captured pipes. Report their lifecycle on the
    // provider's diagnostic pipe so a host can locate an incomplete operation.
    let _ = writeln!(
        std::io::stderr(),
        "storage: starting {} ({remaining_millis} ms)",
        path.display()
    );
    match run_store_executable(path, arguments, None, remaining_millis, MAX_OUTPUT_BYTES) {
        Ok(output) => {
            let _ = writeln!(
                std::io::stderr(),
                "storage: completed {} ({})",
                path.display(),
                output.status
            );
            Ok(output)
        }
        Err(error) => {
            if error.downcast_ref::<CommandDeadlineExpired>().is_some() {
                let _ = writeln!(
                    std::io::stderr(),
                    "storage: deadline expired for {}",
                    path.display()
                );
            }
            Err(error)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::process::Command;
    use std::time::{Duration, Instant};

    use aos_activation::provider::run_command_bounded;

    use super::*;

    fn find_bin(name: &str) -> Option<PathBuf> {
        std::env::var_os("PATH").and_then(|paths| {
            std::env::split_paths(&paths)
                .map(|dir| dir.join(name))
                .find(|candidate| candidate.is_file())
        })
    }

    #[test]
    #[allow(clippy::disallowed_methods)]
    fn timeout_kills_process_group_including_grandchildren_holding_pipes() {
        let (Some(shell), Some(sleep)) = (find_bin("sh"), find_bin("sleep")) else {
            return;
        };
        let mut command = Command::new(&shell);
        command.args(["-c", &format!("({} 30) & wait", sleep.display())]);

        let started = Instant::now();
        let error =
            run_command_bounded(command, None, 100, MAX_OUTPUT_BYTES, MAX_OUTPUT_BYTES).unwrap_err();
        assert!(error.downcast_ref::<CommandDeadlineExpired>().is_some());
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "grandchild held pipe open after timeout ({:?})",
            started.elapsed()
        );
    }
}
