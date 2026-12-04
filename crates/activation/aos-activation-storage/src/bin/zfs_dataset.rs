//! Command entry point for OpenZFS storage-dataset resources.

#![forbid(unsafe_code)]

use aos_activation::provider::{ProviderLimits, run_stdio_provider};
use aos_activation_storage::native_zfs_dataset;

fn main() {
    run_stdio_provider(
        "aos-zfs-dataset-provider",
        ProviderLimits::CANONICAL,
        native_zfs_dataset::handle,
    );
}
