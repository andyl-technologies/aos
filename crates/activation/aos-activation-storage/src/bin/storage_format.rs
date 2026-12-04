//! Command entry point for explicit swap formatting.

#![forbid(unsafe_code)]

use aos_activation::provider::{ProviderLimits, run_stdio_provider};
use aos_activation_storage::native_storage_format;

fn main() {
    run_stdio_provider(
        "aos-storage-format-provider",
        ProviderLimits::CANONICAL,
        native_storage_format::handle,
    );
}
