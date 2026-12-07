//! Process entry point for package-owned Nix store resources.

use aos_activation::provider::{ProviderLimits, run_stdio_provider};
use aos_activation_nix_store::handler::NixStoreProvider;

fn main() {
    let provider = NixStoreProvider::production();
    run_stdio_provider(
        "aos-nix-store-provider",
        ProviderLimits::CANONICAL,
        move |purpose: &str, input: &[u8]| provider.handle(purpose, input),
    );
}
