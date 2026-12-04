//! Command entry point for OpenZFS storage-pool resources.

#![forbid(unsafe_code)]

use aos_activation::provider::{ProviderLimits, run_stdio_provider};
use aos_activation_storage::native_zfs_pool;

fn main() {
    run_stdio_provider(
        "aos-zfs-pool-provider",
        ProviderLimits::CANONICAL,
        native_zfs_pool::handle,
    );
}
