//! Process entry point for the package-owned AOS filesystem provider.

#![forbid(unsafe_code)]

use aos_activation::provider::{ProviderLimits, run_stdio_provider};
use aos_activation_filesystem::handler::native::NativeFilesystem;

fn main() {
    run_stdio_provider(
        "aos-filesystem-provider",
        ProviderLimits::CANONICAL,
        NativeFilesystem::production(),
    );
}
