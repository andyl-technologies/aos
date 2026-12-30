//! Shared multicall entry point for the metadata acquisition and policy providers.
//!
//! Dispatches on `argv[0]` basename so `aos-metadata-policy-provider` can be
//! installed as a single-component sibling symlink rather than duplicating the
//! compiled provider binary in the initrd and root filesystem closures.

use std::path::Path;

#[tokio::main]
async fn main() {
    let argv0 = std::env::args().next().unwrap_or_default();
    let binary = Path::new(&argv0)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("aos-metadata-acquisition-provider");

    if binary == "aos-metadata-policy-provider" {
        if let Err(error) = aos_platform_metadata::policy::run_policy_provider_from_process().await
        {
            eprintln!("aos-metadata-policy-provider: {error:#}");
            std::process::exit(1);
        }
        return;
    }

    if let Err(error) = aos_platform_metadata::provider::run_provider_from_process().await {
        eprintln!("aos-metadata-acquisition-provider: {error:#}");
        std::process::exit(1);
    }
}
