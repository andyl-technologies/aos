//! Bounded process entry point for native host firewall reconciliation.
//!
//! The runtime passes one action and a resolved JSON invocation. This process
//! emits the operation's outputs or a native observation on standard output.

#![forbid(unsafe_code)]

use aos_activation::provider::{ProviderLimits, run_stdio_provider};
use aos_activation_nftables::NetworkRulesetProvider;

const MAX_INVOCATION_BYTES: u64 = 16 * 1024 * 1024;
const MAX_RESULT_BYTES: usize = 1024 * 1024;

fn main() {
    let arguments = std::env::args_os().skip(1).collect::<Vec<_>>();
    if arguments.as_slice() == ["--version"] {
        println!("aos-network-ruleset-provider {}", env!("CARGO_PKG_VERSION"));
        return;
    }

    run_stdio_provider(
        "aos-network-ruleset-provider",
        ProviderLimits::new(MAX_INVOCATION_BYTES, MAX_RESULT_BYTES),
        NetworkRulesetProvider::production(),
    );
}
