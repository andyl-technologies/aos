//! Process entry point for the package-owned BPF-LSM policy provider.

#![forbid(unsafe_code)]

use aos_activation::provider::{ProviderLimits, run_stdio_provider};
use aos_activation_bpf::EbpfLsmProvider;

fn main() {
    run_stdio_provider(
        "aos-ebpf-lsm-provider",
        ProviderLimits::CANONICAL,
        EbpfLsmProvider::production(),
    );
}
