//! Process entry point for the package-owned kernel-tunable provider.

#![forbid(unsafe_code)]

use aos_activation::provider::{ProviderLimits, run_stdio_provider};
use aos_activation_sysctl::KernelTunableProvider;

fn main() {
    run_stdio_provider(
        "aos-kernel-tunable-provider",
        ProviderLimits::COMPACT,
        KernelTunableProvider::production(),
    );
}
