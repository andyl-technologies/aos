//! Command entry point for encrypted block-device mappings.

#![forbid(unsafe_code)]

use aos_activation::provider::{ProviderLimits, run_stdio_provider};
use aos_activation_storage::native_cryptsetup;

fn main() {
    run_stdio_provider(
        "aos-cryptsetup-provider",
        ProviderLimits::CANONICAL,
        native_cryptsetup::handle,
    );
}
