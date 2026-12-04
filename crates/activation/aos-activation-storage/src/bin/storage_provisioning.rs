//! Command entry point for one-time storage provisioning.

#![forbid(unsafe_code)]

use aos_activation::provider::{ProviderLimits, run_stdio_provider};
use aos_activation_storage::native_storage_provisioning;

fn main() {
    run_stdio_provider(
        "aos-storage-provisioning-provider",
        ProviderLimits::CANONICAL,
        native_storage_provisioning::handle,
    );
}
