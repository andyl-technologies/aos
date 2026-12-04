//! Process entry point for the package-owned BPF network policy provider.

#![forbid(unsafe_code)]

use aos_activation::provider::{ProviderLimits, run_stdio_provider};
use aos_activation_bpf::EbpfNetPolicyProvider;

fn main() {
    run_stdio_provider(
        "aos-ebpf-net-policy-provider",
        ProviderLimits::CANONICAL,
        EbpfNetPolicyProvider::production(),
    );
}
