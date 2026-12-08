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
